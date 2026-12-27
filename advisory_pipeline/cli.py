"""Command line. Run `python -m advisory_pipeline --help`."""
import argparse
import json
import webbrowser
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import dashboard
from .claude import ClaudeClient
from .feeds.github import GitHubFeed
from .feeds.nvd import NvdFeed, parse_cve
from .decisions import FILE, DecisionError, Decisions
from .export import FORMATS, ExportError
from .flags import KillSwitch, load_flags
from .gitlab import GitLab
from .inventory import load_projects
from .models import Status
from .pipeline import evaluate, grouped, merged, poll, publish, unanalysed
from .report import render
from .serve import Server, make_report
from .store import Store, now


def main(argv=None):
    p = argparse.ArgumentParser(prog="advisory_pipeline")
    p.add_argument("--config", default="config", help="folder with projects.json and flags.json")
    p.add_argument("--state", default="state", help="folder for the database, reports and kill switch")
    sub = p.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="poll the feeds, match, triage and publish")
    run.add_argument("--first-days", type=int, default=7, help="how far back the first run looks")
    run.add_argument("--no-poll", action="store_true", help="only re-check stored advisories")
    imp = sub.add_parser("import-nvd", help="load NVD JSON files, no network needed")
    imp.add_argument("files", nargs="+")
    allow = sub.add_parser("allow-writes", help="turn the kill switch off for a limited time")
    allow.add_argument("--hours", type=float, required=True)
    sub.add_parser("stop-writes", help="kill switch: block all GitLab writes now")
    web = sub.add_parser("serve", help="open the dashboard with True and False buttons, on this computer only")
    web.add_argument("--port", type=int, default=8765)
    web.add_argument("--no-open", action="store_true", help="do not open the browser")
    doc = sub.add_parser("report", help="save a vulnerability assessment report from the last run")
    doc.add_argument("--project", default="", help="one project, or all if left out")
    doc.add_argument("--format", choices=list(FORMATS), default="pdf")
    doc.add_argument("--prepared-by", default="", help="name to show on the report")
    doc.add_argument("--out", help="folder to save in, normally the reports folder in the state folder")
    fix = sub.add_parser("export-fixes", help="write AFFECTED findings as a fix list the patcher can apply")
    fix.add_argument("--out", help="file to write, default is fixes.json in the state folder")
    sub.add_parser("metrics", help="real numbers from this database")
    args = p.parse_args(argv)

    state = Path(args.state)
    switch = KillSwitch(state / "kill_switch.json")
    if args.command == "stop-writes":
        switch.stop()
        print("Writes are blocked.")
        return 0
    if args.command == "allow-writes":
        try:
            print(f"Writes allowed until {switch.allow(args.hours):%Y-%m-%d %H:%M} UTC.")
        except ValueError as exc:
            p.error(str(exc))
        return 0

    store = Store(state / "advisories.db")
    run_id = now().strftime("%Y%m%d-%H%M%S")
    if args.command == "import-nvd":
        records = []
        for name in args.files:
            data = json.loads(Path(name).read_text(encoding="utf-8"))
            records += [i["cve"] for i in data["vulnerabilities"]] if "vulnerabilities" in data else [data]
        store.save_advisories([parse_cve(r) for r in records])
        store.log(run_id, "import", count=len(records))
        print(f"Imported {len(records)} CVE record(s).")
        return 0
    if args.command == "metrics":
        print(json.dumps(metrics(store), indent=2))
        return 0

    if args.command == "report":
        try:
            name, _, raw = make_report(state, args.project, args.format, args.prepared_by)
        except ExportError as exc:
            p.error(str(exc))
        folder = Path(args.out) if args.out else state / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(raw)
        print(f"Saved: {folder / name}")
        return 0

    if args.command == "export-fixes":
        from .fixes import export
        out = Path(args.out) if args.out else state / "fixes.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        written = export(store, out)
        print(f"Wrote {len(written)} affected finding(s) to {out}")
        return 0

    if args.command == "serve":
        if not store.get_meta("dashboard"):
            p.error("there are no results yet, use the run command first")
        try:
            server = Server(state, args.port)
        except OSError:
            p.error(f"port {args.port} is in use, try --port {args.port + 1}")
        print(f"Dashboard: {server.url}\nDecisions: {store.get_meta('decisions_path')}\nPress Control+C to stop.", flush=True)
        if not args.no_open:
            webbrowser.open(server.url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            server.server_close()
        return 0

    flags = load_flags(Path(args.config) / "flags.json")
    projects = load_projects(Path(args.config) / "projects.json")
    client = ClaudeClient.from_env() if flags["agent"] else None
    errors = [] if args.no_poll else poll(
        store, run_id, NvdFeed(), GitHubFeed(), projects, args.first_days,
        say=lambda text: print(text, flush=True))
    decisions_path = Path(args.config).resolve() / FILE
    try:
        decisions = Decisions(decisions_path)
    except DecisionError as exc:           # everything goes back to review, nothing is hidden
        decisions = None
        errors.append(str(exc))
    waiting_for_agent = evaluate(store, run_id, projects, client, flags["agent"], decisions)
    findings = store.findings()
    advisories = [merged(i, g) for i, g in grouped(store.advisories()).items()]
    unread = unanalysed(advisories, projects)
    waiting = sum(bool(a.unresolved) for a in advisories if a.source == "nvd")
    report = state / "reports" / f"{run_id}.md"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(render(run_id, findings, projects, unread, errors, waiting), encoding="utf-8")

    page = state / "dashboard.html"
    data = dashboard.collect(run_id, now(), findings, advisories, projects, unread, errors, waiting,
                             flags, switch.is_open())
    store.set_meta("dashboard", {**data, "findings": []})
    store.set_meta("decisions_path", str(decisions_path))
    page.write_text(dashboard.page(data), encoding="utf-8")

    counts = Counter(f.status.value for f in findings)
    print("Results: " + ", ".join(f"{s.value} {counts[s.value]}" for s in Status))
    print(f"Report:  {report}")
    print(f"Browser: {page}")
    if counts[Status.NEEDS_REVIEW.value]:
        print("Review:  use the serve command to mark findings true or false")
    if flags["agent"] and client is None:
        print("Agent:   flag is on but ANTHROPIC_API_KEY is not set, version results kept as they are")
    if waiting_for_agent:
        print(f"Agent:   {waiting_for_agent} findings wait for the next run (limit per run), they stay affected")
    for note in publish(store, run_id, flags, GitLab.from_env(switch)):
        print(f"GitLab:  {note}")
    for error in errors:
        print(f"ERROR:   {error}")
    return 2 if errors else 0


def metrics(store):
    rows = store.db.execute("SELECT source, first_seen FROM advisories").fetchall()
    findings = store.findings()
    last = store.db.execute("SELECT detail FROM log WHERE event='evaluated' ORDER BY at DESC LIMIT 1").fetchone()
    hits = {f.advisory_id for f in findings}
    weeks = (now() - min(datetime.fromisoformat(r[1]) for r in rows)).days / 7 if rows else 0
    return {
        "projects": json.loads(last[0])["projects"] if last else 0,
        "advisories_read_by_source": dict(Counter(r[0] for r in rows)),
        "advisories_that_match_a_dependency": len(hits),
        "matching_advisories_per_week": round(len(hits) / weeks, 1) if weeks >= 2 else "needs 2 weeks of runs",
        "findings_by_status": dict(Counter(f.status.value for f in findings)),
        "agent_decisions": store.db.execute("SELECT COUNT(*) FROM log WHERE event='agent'").fetchone()[0],
    }
