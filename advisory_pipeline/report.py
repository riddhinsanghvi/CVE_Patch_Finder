"""Markdown report."""
from collections import Counter

from .models import Status

ORDER = [Status.AFFECTED, Status.PROPOSED_SAFE, Status.NEEDS_REVIEW, Status.FALSE_ALARM]
LABEL = {Status.AFFECTED: "Affected", Status.PROPOSED_SAFE: "Proposed safe, human must confirm",
         Status.NEEDS_REVIEW: "Needs review", Status.FALSE_ALARM: "False alarm, marked by a person"}


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def render(run_id, findings, projects=(), unread=(), errors=(), waiting=0):
    counts = Counter(f.status for f in findings)
    out = [f"# Advisory report {run_id}", ""]
    out += [f"- {LABEL[s]}: {counts[s]}" for s in ORDER]
    out += [f"- Ruled out by version: {counts[Status.NOT_AFFECTED]}", ""]
    if waiting:
        out += [f"NVD has not analysed {waiting} stored CVE(s) yet. They are checked with the reporter's own "
                "version data where it exists. Those that only seem to name an installed package are at the end.", ""]
    if errors:
        out += ["## Feed errors (results may be missing)", "", *[f"- {cell(e)}" for e in errors], ""]
    warnings = [(p.name, w) for p in projects for w in p.warnings]
    if warnings:
        out += ["## Blind spots", "", *[f"- {cell(n)}: {cell(w)}" for n, w in warnings], ""]
    for status in ORDER:
        rows = [f for f in findings if f.status is status]
        if rows:
            out += [f"## {LABEL[status]}", "", "| Advisory | Project | Package | Version | Severity | Tier | Reason |",
                    "|---|---|---|---|---|---|---|"]
            for f in rows:
                out.append("| " + " | ".join(cell(x) for x in (
                    f.advisory_id, f.project, f.package, f.version, f.severity or "unknown", f.tier, f.reason)) + " |")
            out.append("")
            for f in rows:
                for e in f.evidence:
                    out.append(f"- {cell(f.advisory_id)} evidence: {cell(e['path'])} line {e['line']}: {cell(e['quote'])}")
            out.append("")
    if unread:
        out += ["## CVEs a person must read", "",
                *[f"- {cell(a.title)} ({cell(a.unresolved)}): {cell(a.url)}" for a in unread], ""]
    return "\n".join(out)
