"""Runs one pass: poll, extract, match, triage, publish."""
import hashlib
import json
import re
from dataclasses import replace
from datetime import timedelta

from .agent import Workspace, needs_agent, triage
from .extract import extract, is_advisory
from .flags import WritesStopped
from .gitlab import MAX_TICKETS_PER_RUN
from .http import FetchError
from .matcher import combine, match, normalise
from .models import Advisory, Status
from .report import render
from .store import now

OVERLAP = timedelta(hours=2)               # re-read a little, so late entries are not missed
MAX_AGENT_RUNS = 20                        # limits the Claude cost of one run
FEED_ERRORS = (FetchError, KeyError, TypeError, ValueError)


def poll(store, run_id, nvd, blogs, client=None, first_days=7, github=None, projects=(),
         say=lambda text: None):
    errors, until = [], now()

    def since(feed):
        last = store.checkpoint(feed)
        return last - OVERLAP if last else until - timedelta(days=first_days)

    if github:
        say("Reading GitHub advisories for your packages...")
        try:
            found = github.poll(projects)
            store.replace_source("github", found)
            store.log(run_id, "feed", feed="github", read=len(found))
        except FEED_ERRORS as exc:
            errors.append(f"github: {exc}")

    say("Reading NVD. This can take a few minutes...")
    try:
        found = nvd.poll(since("nvd"), until)
        store.save_advisories(found, ("nvd", until.isoformat()))
        store.log(run_id, "feed", feed="nvd", read=len(found))
    except FEED_ERRORS as exc:
        errors.append(f"nvd: {exc}")

    for feed in blogs:
        say(f"Reading {feed.name}...")
        try:
            posts = feed.poll(since(feed.name), until)
            if feed.gap and store.checkpoint(feed.name):
                errors.append(f"{feed.name}: older posts may have been missed since the last run")
            keep, ignored = [], []
            for post in posts:
                if store.has(post.url):
                    continue
                if post.fetched and not is_advisory(post):
                    ignored.append(post.title)
                    continue
                advisory, cves = extract(post, client)
                for cve in cves:
                    if not store.has(cve):
                        record = nvd.by_id(cve)   # a failure keeps the old checkpoint, so we retry
                        if record:
                            keep.append(record)
                        else:
                            advisory.unresolved = advisory.unresolved or f"{cve} has no NVD record yet"
                keep.append(advisory)
            store.save_advisories(keep, (feed.name, until.isoformat()))
            store.log(run_id, "feed", feed=feed.name, read=len(posts), ignored=ignored)
        except FEED_ERRORS as exc:
            errors.append(f"{feed.name}: {exc}")
    for error in errors:
        store.log(run_id, "error", message=error)
    return errors


def grouped(advisories):
    """Puts records about the same CVE together. Returns {id: [advisories]}."""
    groups = {}
    for a in advisories:
        groups.setdefault(a.cve or a.id, []).append(a)
    return groups


def merged(group_id, group):
    """One advisory for display and for the agent. GitHub's text comes first."""
    group = sorted(group, key=lambda a: a.source != "github")
    first = group[0]
    title = first.title if first.title.startswith(group_id) or first.source not in ("github", "nvd") \
        else f"{group_id}: {first.title}"
    return Advisory(group_id, " + ".join(sorted({a.source for a in group})), title, first.url, first.published,
                    "\n\n".join(a.summary for a in group), next((a.severity for a in group if a.severity), ""),
                    [r for a in group for r in a.ranges], any(a.conditional for a in group),
                    "" if first.source == "github" else first.unresolved)


def unanalysed(advisories, projects):
    """NVD records that could not be matched but seem to name an installed package.

    Indirect packages often have everyday names (debug, send), so those only count
    when the record opens with the name, as in "cookie is a basic HTTP cookie parser"."""
    deps = [d for p in projects for d in p.dependencies]
    direct = {d.name.lower() for d in deps if d.direct}
    installed, exact = {}, {normalise(d.name) for d in deps}
    for d in deps:
        installed.setdefault(d.name.lower(), set()).add(d.version or d.declared or "unknown")
    context = re.compile(r"\b(npm|node(\.js)?|javascript|pypi|python|package|library|module)\b", re.I)
    out = []
    for a in advisories:
        if a.source != "nvd" or not a.unresolved or any(normalise(r.package) in exact for r in a.ranges):
            continue                       # the last case is already in the findings table
        opens_with = (a.summary.split() or [""])[0].lower().strip(",:.")
        named = {opens_with} & set(installed)
        if context.search(a.summary):
            named |= {n for n in direct if re.search(rf"(?<![\w.-]){re.escape(n)}(?![\w-])", a.summary, re.I)}
        if named:
            have = "; ".join(f"{n} {', '.join(sorted(installed[n]))}" for n in sorted(named))
            out.append(replace(a, unresolved=f"{a.unresolved}. You have: {have}"))
    return out


def _fingerprint(advisory, finding, project):
    """Changes when the advisory, the match, or any readable project file changes."""
    h = hashlib.sha256(json.dumps([advisory.summary, advisory.conditional, finding.to_dict()]).encode())
    ws = Workspace(project.path)
    for rel in ws.files():
        h.update(rel.encode() + b"\0" + (ws.root / rel).read_bytes())
    return h.hexdigest()


def evaluate(store, run_id, projects, client=None, use_agent=False):
    """Re-checks every stored advisory, because the projects may have changed."""
    keys, agent_runs, waiting = set(), 0, 0
    for group_id, group in grouped(store.advisories()).items():
        advisory = merged(group_id, group)
        for project in projects:
            by_version = {}
            for found in (f for a in group for f in match(a, project)):
                found.advisory_id = group_id
                by_version.setdefault(found.key, []).append(found)
            for finding in map(combine, by_version.values()):
                keys.add(finding.key)
                digest = ""
                if use_agent and client and needs_agent(advisory, finding):
                    digest = _fingerprint(advisory, finding, project)
                    old, old_digest = store.previous(finding.key)
                    if old and old_digest == digest:
                        continue           # nothing changed, do not pay for the agent twice
                    if agent_runs >= MAX_AGENT_RUNS:
                        waiting, digest = waiting + 1, ""   # stays affected, checked next run
                    else:
                        agent_runs += 1
                        triage(advisory, finding, project, client)
                        store.log(run_id, "agent", key=finding.key, status=finding.status.value, reason=finding.reason)
                        if "agent failed" in finding.reason:
                            digest = ""    # try again next run
                store.save_finding(finding, digest)
    gone = store.prune(keys)
    store.log(run_id, "evaluated", projects=len(projects), findings=len(keys), removed=gone)
    return waiting


def publish(store, run_id, flags, gitlab):
    """All outside writes happen here. Returns lines describing what happened."""
    notes = []
    if not (flags["gitlab_mr"] or flags["auto_ticket"]):
        return ["GitLab output is off (feature flags)"]
    if gitlab is None:
        return ["GitLab output skipped: GITLAB_PROJECT and GITLAB_TOKEN are not set"]
    try:
        pending = [f for f in store.findings("sent=0") if f.status is not Status.NOT_AFFECTED]
        if flags["gitlab_mr"] and pending:
            url = gitlab.open_review(run_id, pending, render(run_id, pending))
            for f in pending:
                store.mark("sent", f.key, 1)
            store.log(run_id, "merge_request", url=url, findings=len(pending))
            notes.append(f"merge request: {url}")
        if flags["auto_ticket"]:
            # Only version-confirmed findings, and only after they were put in a merge request
            todo = [f for f in store.findings("ticket IS NULL AND sent=1") if f.status is Status.AFFECTED]
            for f in todo[:MAX_TICKETS_PER_RUN]:
                url, created = gitlab.open_ticket(f)
                store.mark("ticket", f.key, url)
                store.log(run_id, "ticket", key=f.key, url=url, created=created)
                notes.append(f"ticket: {url}")
            if len(todo) > MAX_TICKETS_PER_RUN:
                notes.append(f"{len(todo) - MAX_TICKETS_PER_RUN} tickets held back by the per-run limit")
    except (WritesStopped, *FEED_ERRORS) as exc:
        store.log(run_id, "publish_stopped", reason=str(exc))
        notes.append(f"STOPPED: {exc}")
    return notes
