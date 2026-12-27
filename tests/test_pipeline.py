import contextlib
import importlib.util
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from advisory_pipeline import agent, dashboard, export, fixes, inventory, pipeline
from advisory_pipeline.cli import main
from advisory_pipeline.decisions import DecisionError, Decisions
from advisory_pipeline.feeds.github import GitHubFeed, parse_advisory
from advisory_pipeline.feeds.nvd import NvdFeed, parse_cve
from advisory_pipeline.flags import KillSwitch, WritesStopped, load_flags
from advisory_pipeline.gitlab import GitLab
from advisory_pipeline.http import FetchError
from advisory_pipeline.matcher import match
from advisory_pipeline.models import Advisory, AffectedRange, Dependency, Finding, Project, Status
from advisory_pipeline.serve import Server
from advisory_pipeline.store import Store
from advisory_pipeline.versions import declared_interval, in_range, interval_overlap, parse

ROOT = Path(__file__).parent.parent
NVD = Path(__file__).parent / "fixtures" / "nvd"
UTC = timezone.utc


def cve(name):
    return json.loads((NVD / f"{name}.json").read_text(encoding="utf-8"))


def project(*deps, path="."):
    return Project("app", str(path), list(deps))


def advisory(*ranges, source="nvd", **kw):
    return Advisory("CVE-1", source, "t", ranges=list(ranges), **kw)


class Versions(unittest.TestCase):
    def test_order(self):
        ordered = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.2.0", "1.10.0"]
        self.assertEqual(sorted(reversed(ordered), key=parse), ordered)

    def test_unknown_formats_are_none(self):
        for v in ("", "latest", "1.x", "git+https://x", None):
            self.assertIsNone(parse(v))
        self.assertIsNone(parse("1.0rc1", "pypi"))

    def test_boundaries(self):
        r = AffectedRange("p", "npm", start="1.0.0", end="2.0.0")
        self.assertEqual([in_range(v, r) for v in ("0.9.9", "1.0.0", "1.9.9", "2.0.0")], [False, True, True, False])
        r.end_inclusive = True
        self.assertTrue(in_range("2.0.0", r))

    def test_declared(self):
        self.assertEqual(declared_interval("^0.2.3"), ("0.2.3", "0.3.0"))
        self.assertIsNone(declared_interval(">=1 || 3"))
        r = AffectedRange("p", "npm", end="1.5.0")
        self.assertEqual(interval_overlap(("1.0.0", "2.0.0"), r), "partial")
        self.assertEqual(interval_overlap(("1.5.0", "2.0.0"), r), "outside")
        self.assertEqual(interval_overlap(("1.0.0", "1.4.0"), r), "inside")


class Matching(unittest.TestCase):
    def status(self, adv, dep):
        found = match(adv, project(dep))
        return (found[0].status, found[0].tier) if found else None

    def test_real_nvd_records(self):
        lodash = parse_cve(cve("CVE-2019-10744"))
        self.assertEqual(self.status(lodash, Dependency("lodash", "npm", "4.17.4")), (Status.AFFECTED, 1))
        self.assertEqual(self.status(lodash, Dependency("lodash", "npm", "4.17.12")), (Status.NOT_AFFECTED, 1))
        ejs = parse_cve(cve("CVE-2022-29078"))
        self.assertEqual(self.status(ejs, Dependency("ejs", "npm", "3.1.6")), (Status.AFFECTED, 1))

    def test_tier_two(self):
        adv = advisory(AffectedRange("p", "npm", end="1.5.0"))
        self.assertEqual(self.status(adv, Dependency("p", "npm", declared="^1.0.0")), (Status.NEEDS_REVIEW, 2))
        self.assertEqual(self.status(adv, Dependency("p", "npm", declared="^1.6.0")), (Status.NOT_AFFECTED, 2))
        self.assertEqual(self.status(adv, Dependency("p", "npm", declared="*")), (Status.NEEDS_REVIEW, 2))

    def test_tier_three_never_says_affected(self):
        adv = advisory(AffectedRange("p", "", end="1.5.0"))
        self.assertEqual(self.status(adv, Dependency("p", "npm", "1.0.0")), (Status.NEEDS_REVIEW, 3))

    def test_other_ecosystem_is_not_matched(self):
        self.assertIsNone(self.status(advisory(AffectedRange("p", "pypi", end="9")), Dependency("p", "npm", "1.0.0")))

    def test_one_unknown_range_blocks_not_affected(self):
        adv = advisory(AffectedRange("p", "npm", end="1.0.0"), AffectedRange("p", "npm", parseable=False))
        self.assertEqual(self.status(adv, Dependency("p", "npm", "2.0.0"))[0], Status.NEEDS_REVIEW)

    def test_single_listed_version_cannot_rule_others_out(self):
        # Real case: NVD lists only axios 1.5.1, while older versions are affected too
        adv = parse_cve(cve("CVE-2023-45857"))
        self.assertEqual(self.status(adv, Dependency("axios", "npm", "0.18.0"))[0], Status.NEEDS_REVIEW)

    def test_unanalysed_cves_are_shown(self):
        cookie = advisory(unresolved="x", summary="cookie is a basic HTTP cookie parser")
        other = advisory(unresolved="x", summary="A router sends a cookie")
        p = project(Dependency("cookie", "npm", "0.3.1"))
        found = pipeline.unanalysed([cookie, other], [p])
        self.assertEqual(len(found), 1)
        self.assertIn("You have: cookie 0.3.1", found[0].unresolved)

    def test_passing_mention_is_ignored_when_the_product_is_named(self):
        p = project(Dependency("typescript", "npm", "6.0.3", direct=True))
        text = "Effect is a TypeScript framework for JavaScript"
        self.assertEqual(pipeline.unanalysed([advisory(AffectedRange("effect"), unresolved="x", summary=text)], [p]), [])
        self.assertEqual(len(pipeline.unanalysed([advisory(unresolved="x", summary=text)], [p])), 1)

    def test_reporter_versions_are_used_before_nvd_analysis(self):
        # Real case: the reporter calls the package node-glob, npm calls it glob
        adv = parse_cve(cve("CVE-2026-137196"))
        self.assertIn("node-glob >= 13.0.5, < 14.0.6", adv.unresolved)
        p = project(Dependency("glob", "npm", "7.2.3"))
        self.assertEqual(match(adv, p), [])
        self.assertIn("You have: glob 7.2.3", pipeline.unanalysed([adv], [p])[0].unresolved)
        # With the same name it is matched, and the name tier never says affected
        for version, want in (("7.2.3", Status.NOT_AFFECTED), ("13.0.5", Status.NEEDS_REVIEW), ("14.0.6", Status.NOT_AFFECTED)):
            self.assertEqual(self.status(adv, Dependency("node-glob", "npm", version)), (want, 3))

    def test_unclear_reporter_versions_never_rule_out(self):
        for extra in ({"versions": [{"version": "all", "status": "affected"}]}, {"versions": []},
                      {"versions": [{"version": "1.0", "status": "unknown"}]},
                      {"defaultStatus": "affected", "versions": [{"version": "2.0", "status": "unaffected"}]},
                      {"versions": [{"version": "1.0", "lessThan": "1.*", "status": "affected"}]}):
            adv = parse_cve({"id": "CVE-1", "affected": [{"affectedData": [{"product": "p", **extra}]}]})
            self.assertEqual(self.status(adv, Dependency("p", "npm", "9.0.0"))[0], Status.NEEDS_REVIEW, extra)


def github(package, ranges, cve_id="CVE-2026-137196", ghsa="GHSA-qxr8-q827-836c", **extra):
    return {"ghsa_id": ghsa, "cve_id": cve_id, "summary": "s", "description": "d", "severity": "medium",
            "html_url": f"https://github.com/advisories/{ghsa}", "withdrawn_at": None,
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": package}, "vulnerable_version_range": r}
                                for r in ranges], **extra}


class GitHubSource(unittest.TestCase):
    def evaluate(self, dep, *advisories):
        store, p = Store(":memory:"), project(dep)
        store.save_advisories(advisories)
        pipeline.evaluate(store, "r", [p])
        groups = pipeline.grouped(store.advisories())
        unread = pipeline.unanalysed([pipeline.merged(i, g) for i, g in groups.items()], [p])
        return [(f.advisory_id, f.status, f.source) for f in store.findings()], unread

    def test_settles_the_glob_case(self):
        records = parse_cve(cve("CVE-2026-137196")), parse_advisory(github("glob", [">= 13.0.5, <= 14.0.5"]))
        for version, want in (("7.2.3", Status.NOT_AFFECTED), ("13.0.5", Status.AFFECTED), ("14.0.6", Status.NOT_AFFECTED)):
            found, unread = self.evaluate(Dependency("glob", "npm", version), *records)
            self.assertEqual(found, [("CVE-2026-137196", want, "github")])
            self.assertEqual(unread, [])

    def test_affected_wins_when_sources_disagree(self):
        nvd = parse_cve(cve("CVE-2019-10744"))
        gh = parse_advisory(github("lodash", ["< 4.0.0"], "CVE-2019-10744"))
        dep = Dependency("lodash", "npm", "4.17.4")
        self.assertEqual(self.evaluate(dep, nvd, gh)[0], [("CVE-2019-10744", Status.AFFECTED, "github + nvd")])
        gh = parse_advisory(github("lodash", ["<= 4.17.20"], "CVE-2019-10744"))
        self.assertEqual(self.evaluate(Dependency("lodash", "npm", "4.17.12"), nvd, gh)[0][0][1], Status.AFFECTED)

    def test_github_does_not_clear_a_version_the_reporter_lists(self):
        nvd = parse_cve(cve("CVE-2026-137196"))
        for r in nvd.ranges:
            r.package = "glob"
        gh = parse_advisory(github("glob", [">= 14.0.0, < 14.0.6"]))
        self.assertEqual(self.evaluate(Dependency("glob", "npm", "13.0.6"), nvd, gh)[0][0][1], Status.NEEDS_REVIEW)

    def test_unclear_range_is_not_safe(self):
        for text in ("", "all", "= 1.0.0, = 1.0.1", "< 2.0.0, < 3.0.0"):
            gh = parse_advisory(github("p", [text]))
            self.assertEqual(self.evaluate(Dependency("p", "npm", "9.0.0"), gh)[0][0][1], Status.NEEDS_REVIEW, text)

    def test_reads_every_page_and_skips_withdrawn(self):
        urls = []

        def fetch(url, headers):
            urls.append(url)
            if "type=reviewed" in url and "after" not in url:
                return [github("p", ["< 1"], ghsa="GHSA-1")], url + "&after=x"
            return [github("p", ["< 1"], ghsa="GHSA-2", withdrawn_at="2026-01-01")] if "after" in url else [], None
        found = GitHubFeed(fetch).poll([project(Dependency("@a/p", "npm", "1.0.0"))])
        self.assertEqual([a.id for a in found], ["GHSA-1"])
        self.assertEqual(len(urls), 3)
        self.assertIn("affects=%40a%2Fp", urls[0])

    def test_withdrawn_later_is_removed_but_failure_keeps_old_data(self):
        def fail(*a):
            raise FetchError("HTTP 403")
        store = Store(":memory:")
        store.save_advisories([parse_advisory(github("p", ["< 1"]))])
        nvd = NvdFeed(lambda *a: {"totalResults": 0, "vulnerabilities": []}, lambda s: None)
        p = [project(Dependency("p", "npm", "0.1.0"))]
        self.assertEqual(pipeline.poll(store, "r", nvd, GitHubFeed(fail), p), ["github: HTTP 403"])
        self.assertEqual(len(store.advisories()), 1)
        pipeline.poll(store, "r", nvd, GitHubFeed(lambda *a: ([], None)), p)
        self.assertEqual(store.advisories(), [])


class Inventory(unittest.TestCase):
    def test_lockfile_gives_indirect_versions(self):
        p = inventory.load_project("shop", ROOT / "vulnerable-shopping-app")
        found = {(d.name, d.version): d for d in p.dependencies}
        self.assertTrue(found[("lodash", "4.17.4")].direct)
        self.assertIn(("qs", "6.5.0"), found)
        self.assertEqual(p.warnings, [])

    def test_gaps_become_warnings(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "package.json").write_text('{"dependencies":{"p":"^1.0.0"}}')
            self.assertIn("not visible", inventory.load_project("a", d).warnings[0])
            Path(d, "package.json").write_text("{broken")
            self.assertIn("could not be read", inventory.load_project("a", d).warnings[0])

    def test_stale_lockfile_is_not_trusted(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "package.json").write_text('{"dependencies":{"p":"1.0.0"}}')
            Path(d, "package-lock.json").write_text(json.dumps({"packages": {
                "": {"dependencies": {"p": "2.0.0"}}, "node_modules/p": {"version": "2.0.0"}}}))
            p = inventory.load_project("a", d)
            self.assertEqual([x.version for x in p.dependencies], ["1.0.0"])
            self.assertIn("out of date", p.warnings[0])


class FakeClaude:
    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []

    def send(self, system, messages, tools):
        self.seen.append(json.loads(json.dumps(messages)))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def call(name, **args):
    return {"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": "1", "name": name, "input": args}]}


class Agent(unittest.TestCase):
    LINE = "app.use(bodyParser.json({ limit: '1mb' }));"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "server.js").write_text(f"// body parser is never urlencoded\n{self.LINE}\n")
        (self.dir / ".env").write_text("TOKEN=hunter2")
        self.dep = Dependency("body-parser", "npm", "1.18.0", direct=True)

    def triage(self, *replies):
        self.client = FakeClaude(*replies)
        p = project(self.dep, path=self.dir)
        adv = parse_cve(cve("CVE-2024-45590"))
        finding = match(adv, p)[0]
        self.assertTrue(agent.needs_agent(adv, finding))
        return agent.triage(adv, finding, p, self.client)

    def verdict(self, verdict="not_affected", line=2, quote=LINE, path="server.js", condition="urlencoded is on"):
        return call("submit_verdict", verdict=verdict, condition=condition, reason="r",
                    evidence=[{"path": path, "line": line, "quote": quote}])

    def test_verified_proof_is_only_a_proposal(self):
        f = self.triage(call("search", text="bodyparser"), self.verdict())
        self.assertEqual(f.status, Status.PROPOSED_SAFE)
        self.assertIn("server.js:2", self.client.seen[1][2]["content"][0]["content"])

    def test_everything_else_stays_affected(self):
        text = {"stop_reason": "end_turn", "content": [{"type": "text", "text": "It is safe"}]}
        cases = {
            "made up quote": [self.verdict(quote="urlencoded: false")],
            "wrong line": [self.verdict(line=1)],
            "comment as proof": [self.verdict(line=1, quote="body parser is never urlencoded")],
            "tiny quote": [self.verdict(quote="1mb")],
            "file outside project": [self.verdict(path="../../etc/passwd")],
            "no condition": [self.verdict(condition="")],
            "no evidence": [call("submit_verdict", verdict="not_affected", condition="c", reason="r", evidence=[])],
            "inconclusive": [self.verdict("inconclusive")],
            "prose only": [text],
            "refusal": [{"stop_reason": "refusal", "content": []}],
            "cut off": [{**self.verdict(), "stop_reason": "max_tokens"}],
            "outage": [FetchError("HTTP 529")],
            "malformed": [{}],
            "never finishes": [call("list_files")] * agent.MAX_TURNS,
        }
        for name, replies in cases.items():
            with self.subTest(name):
                self.assertEqual(self.triage(*replies).status, Status.AFFECTED)

    def test_package_used_by_another_package_cannot_be_cleared(self):
        self.dep.dependents = ["express"]
        self.assertEqual(self.triage(self.verdict()).status, Status.AFFECTED)

    def test_secrets_and_links_out_are_hidden(self):
        ws = agent.Workspace(self.dir)
        (self.dir / "link.txt").symlink_to("/etc/hostname")
        self.assertEqual(ws.files(), ["server.js"])
        self.assertNotIn("hunter2", ws.run("search", {"text": "TOKEN"}))
        with self.assertRaises(ValueError):
            ws.run("read_file", {"path": ".env"})


class Feeds(unittest.TestCase):
    T0, T1 = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)

    def test_nvd_reads_every_page(self):
        pages = [{"totalResults": 2, "vulnerabilities": [{"cve": cve("CVE-2019-10744")}]},
                 {"totalResults": 2, "vulnerabilities": [{"cve": cve("CVE-2022-29078")}]}]
        found = NvdFeed(lambda *a: pages.pop(0), lambda s: None).poll(self.T0, self.T1)
        self.assertEqual([a.id for a in found], ["CVE-2019-10744", "CVE-2022-29078"])

    def test_failure_keeps_checkpoint_and_is_reported(self):
        def fail(*a):
            raise FetchError("HTTP 503")
        store = Store(":memory:")
        errors = pipeline.poll(store, "r", NvdFeed(fail, lambda s: None), GitHubFeed(fail),
                               [project(Dependency("p", "npm", "1.0.0"))])
        self.assertEqual(len(errors), 2)
        self.assertIsNone(store.checkpoint("nvd"))


class FlagsAndSwitch(unittest.TestCase):
    def test_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "flags.json")
            self.assertFalse(any(load_flags(f).values()))
            f.write_text('{"agent": "true", "gitlab_mr": 1, "auto_ticket": true}')
            self.assertEqual(load_flags(f), {"agent": False, "gitlab_mr": False, "auto_ticket": True})
            switch = KillSwitch(Path(d, "k.json"))
            self.assertFalse(switch.is_open())
            until = switch.allow(1)
            self.assertTrue(switch.is_open())
            self.assertFalse(switch.is_open(until + timedelta(seconds=1)))
            switch.path.write_text("broken")
            self.assertFalse(switch.is_open())
            with self.assertRaises(ValueError):
                switch.allow(10_000)

    def test_shipped_flags_are_off(self):
        self.assertFalse(any(load_flags(ROOT / "config" / "flags.json").values()))


class FakeGitLab(BaseHTTPRequestHandler):
    def _do(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
        path = self.path.split("/projects/")[1]
        self.server.calls.append((self.command, path, body, self.headers.get("PRIVATE-TOKEN")))
        if self.command == "GET":
            out = [i for i in self.server.issues if i["marker"] in self.path]
        else:
            out = {"web_url": f"http://gl/{len(self.server.calls)}"}
            if path.endswith("/issues"):
                self.server.issues.append({**out, "marker": body["labels"].split(",")[1]})
                if self.server.on_issue:
                    self.server.on_issue()
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = _do

    def log_message(self, *a):
        pass


class Publishing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = HTTPServer(("127.0.0.1", 0), FakeGitLab)
        self.server.calls, self.server.issues, self.server.on_issue = [], [], None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.switch = KillSwitch(Path(tmp.name, "k.json"))
        self.gl = GitLab(f"http://127.0.0.1:{self.server.server_port}", "me/repo", "tok", self.switch)
        self.store = Store(":memory:")
        for i in range(7):
            self.store.save_finding(Finding(f"CVE-{i}", "app", "p", "1", Status.AFFECTED, 1, "r"), "")
        self.store.save_finding(Finding("CVE-8", "app", "p", "1", Status.PROPOSED_SAFE, 1, "r"), "")

    def writes(self, end):
        return [c for c in self.server.calls if c[0] == "POST" and c[1].endswith(end)]

    def run_it(self, **flags):
        return pipeline.publish(self.store, "r1", {"gitlab_mr": False, "auto_ticket": False, **flags}, self.gl)

    def test_flags_off_means_no_calls(self):
        self.switch.allow(1)
        self.run_it()
        self.assertEqual(self.server.calls, [])

    def test_kill_switch_blocks_even_with_flags_on(self):
        notes = self.run_it(gitlab_mr=True, auto_ticket=True)
        self.assertIn("STOPPED", notes[0])
        self.assertEqual(self.server.calls, [])

    def test_merge_request_then_limited_tickets_without_duplicates(self):
        self.switch.allow(1)
        self.run_it(gitlab_mr=True, auto_ticket=True)
        self.assertEqual(self.writes("/merge_requests")[0][1], "me%2Frepo/merge_requests")
        self.assertEqual(self.writes("/merge_requests")[0][3], "tok")
        self.assertEqual(len(self.writes("/issues")), 5)
        self.run_it(gitlab_mr=True, auto_ticket=True)
        self.assertEqual(len(self.writes("/merge_requests")), 1)
        self.assertEqual(len(self.writes("/issues")), 7)     # the proposed-safe one never gets a ticket
        self.assertEqual(self.gl.open_ticket(self.store.findings()[0])[1], False)

    def test_kill_switch_works_in_the_middle_of_a_run(self):
        self.switch.allow(1)
        self.server.on_issue = self.switch.stop
        notes = self.run_it(gitlab_mr=True, auto_ticket=True)
        self.assertEqual(len(self.writes("/issues")), 1)
        self.assertIn("STOPPED", notes[-1])

    def test_direct_write_is_blocked(self):
        with self.assertRaises(WritesStopped):
            self.gl._write("/issues", {})


class EndToEnd(unittest.TestCase):
    def test_import_run_metrics(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            base = ["--config", str(ROOT / "config"), "--state", d]
            main(base + ["import-nvd", *map(str, sorted(NVD.glob("*.json")))])
            self.assertEqual(main(base + ["run", "--no-poll"]), 0)
            main(base + ["metrics"])
            self.assertIn("CVE-2019-10744", Path(d, "dashboard.html").read_text(encoding="utf-8"))
            report = next(Path(d, "reports").glob("*.md")).read_text()
        self.assertIn("| CVE-2019-10744 | vulnerable-shopping-app | lodash | 4.17.4 | CRITICAL | 1 |", report)
        self.assertIn('"projects": 1', out.getvalue())

    def test_agent_runs_are_limited_and_continue_next_time(self):
        store = Store(":memory:")
        store.save_advisories([parse_cve(cve("CVE-2019-10744")), parse_cve(cve("CVE-2022-29078"))])
        projects = [inventory.load_project("shop", ROOT / "vulnerable-shopping-app")]
        reply = call("submit_verdict", verdict="inconclusive", condition="", reason="", evidence=[])
        client = FakeClaude(reply, reply)
        with mock.patch.object(pipeline, "MAX_AGENT_RUNS", 1):
            self.assertEqual(pipeline.evaluate(store, "a", projects, client, True), 1)
            self.assertEqual({f.status for f in store.findings()}, {Status.AFFECTED})
            self.assertEqual(pipeline.evaluate(store, "b", projects, client, True), 0)
        self.assertEqual(len(client.seen), 2)

    def test_agent_is_not_paid_twice_for_the_same_input(self):
        store = Store(":memory:")
        store.save_advisories([parse_cve(cve("CVE-2019-10744"))])
        projects = [inventory.load_project("shop", ROOT / "vulnerable-shopping-app")]
        reply = call("submit_verdict", verdict="inconclusive", condition="", reason="", evidence=[])
        client = FakeClaude(reply)
        pipeline.evaluate(store, "a", projects, client, True)
        pipeline.evaluate(store, "b", projects, client, True)
        self.assertEqual(len(client.seen), 1)


class Dashboard(unittest.TestCase):
    def test_untrusted_text_cannot_leave_the_data_block(self):
        bad = "</script><script>alert(1)</script> %DATA% %JS%"
        adv = advisory(AffectedRange("p", "npm", exact="1.0.0"), summary=bad)
        p = project(Dependency("p", "npm", "1.0.0"))
        html = dashboard.page(dashboard.collect("r", datetime.now(UTC), match(adv, p), [adv], [p], errors=[bad]))
        self.assertEqual(html.count("</script>"), 2)
        block = html.split('id="data">')[1].split("</script>")[0]
        self.assertEqual(json.loads(block)["findings"][0]["summary"], bad)
        self.assertNotIn("_HASH%", html)


class Marking(unittest.TestCase):
    """The real web server, with the CVE that matched the wrong "send" package."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        app = self.dir / "app"
        app.mkdir()
        (app / "requirements.txt").write_text("send==1.2.1\nlodash==1.0.0\n")
        (self.dir / "projects.json").write_text('{"projects": [{"name": "app", "path": "app"}]}')
        self.write_cve("< 2.2.6")
        self.run_pipeline()
        self.server = Server(self.dir / "state")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["--config", str(self.dir), "--state", str(self.dir / "state"), *args])
        return code, out.getvalue()

    def write_cve(self, versions):
        path = self.dir / "cve.json"
        sure = {"id": "CVE-2", "configurations": [{"nodes": [{"cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:x:lodash:*:*:*:*:*:python:*:*", "versionEndExcluding": "2.0.0"}]}]}]}
        path.write_text(json.dumps({"vulnerabilities": [{"cve": sure}, {"cve": {"id": "CVE-1", "affected": [
            {"affectedData": [{"product": "send", "versions": [{"version": versions, "status": "affected"}]}]}]}}]}))
        self.cli("import-nvd", str(path))

    def run_pipeline(self):
        code, _ = self.cli("run", "--no-poll")
        return code, self.rows()

    def rows(self):
        store = Store(self.dir / "state" / "advisories.db")
        self.addCleanup(store.db.close)
        return {f.advisory_id: f for f in store.findings()}

    def page(self):
        html = urllib.request.urlopen(self.server.url).read().decode()
        data = json.loads(html.split('id="data">')[1].split("</script>")[0])
        return {f["advisory_id"]: f for f in data["findings"]}

    def post(self, value, reason="different package", cve_id="CVE-1", headers=None, **body):
        row = self.page()[cve_id]
        body = {"key": row["key"], "basis": row["basis"], "value": value, "reason": reason, **body}
        req = urllib.request.Request(self.server.url + "decide", json.dumps(body).encode(),
                                     {"X-Token": self.server.token, **(headers or {})})
        try:
            return urllib.request.urlopen(req).status
        except urllib.error.HTTPError as exc:
            exc.close()
            return exc.code

    def test_false_alarm_is_remembered_and_can_be_undone(self):
        self.assertEqual(self.rows()["CVE-1"].status, Status.NEEDS_REVIEW)
        self.assertEqual(self.post("false"), 200)
        self.assertEqual(self.rows()["CVE-1"].status, Status.FALSE_ALARM)
        self.assertEqual(self.run_pipeline()[1]["CVE-1"].status, Status.FALSE_ALARM)
        self.assertIn("different package", (self.dir / "state" / "dashboard.html").read_text())
        self.assertNotIn(self.server.token, (self.dir / "state" / "dashboard.html").read_text())
        self.assertEqual(self.post("undo", ""), 200)
        self.assertEqual(self.run_pipeline()[1]["CVE-1"].status, Status.NEEDS_REVIEW)

    def test_report_download(self):
        def get(token, **body):
            req = urllib.request.Request(self.server.url + "report", json.dumps(
                {"project": "app", "format": "html", "prepared_by": "Me", **body}).encode(), {"X-Token": token})
            return urllib.request.urlopen(req)
        self.post("false")
        with get(self.server.token) as reply:
            self.assertRegex(reply.headers["Content-Disposition"], r'filename="vulnerability-report-app-[\d-]+\.html"')
            self.assertIn("different package", reply.read().decode())
        for args, code in ((("wrong", {}), 403), ((self.server.token, {"format": "exe"}), 409), ((self.server.token, {"project": "x"}), 409)):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                get(args[0], **args[1])
            self.assertEqual(caught.exception.code, code)
            caught.exception.close()

    def test_a_bug_is_not_reported_as_a_stopped_server(self):
        with mock.patch("advisory_pipeline.serve.decide", side_effect=RuntimeError("bug")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.post("false"), 500)

    def test_workspace_packages_count_as_direct(self):
        app = self.dir / "mono"
        (app / "app" / "web").mkdir(parents=True)
        (app / "package.json").write_text('{"workspaces": ["app/*"]}')
        (app / "app" / "web" / "package.json").write_text('{"dependencies": {"vite": "^8.0.0"}}')
        (app / "package-lock.json").write_text(json.dumps({"packages": {
            "": {}, "app/web": {"dependencies": {"vite": "^7.0.0"}}, "node_modules/vite": {"version": "8.3.6"},
            "node_modules/dep": {"version": "1.0.0", "dev": True}}}))
        p = inventory.load_project("m", app)
        self.assertEqual([(d.name, d.direct, d.dev) for d in p.dependencies], [("vite", True, False), ("dep", False, True)])
        self.assertIn("out of date for app/web: vite", p.warnings[0])

    def test_true_becomes_affected(self):
        self.assertEqual(self.post("true", ""), 200)
        self.assertEqual(self.run_pipeline()[1]["CVE-1"].status, Status.AFFECTED)

    def test_survives_deleting_the_state_folder(self):
        self.post("false")
        (self.dir / "state" / "advisories.db").unlink()
        self.write_cve("< 2.2.6")
        self.assertEqual(self.run_pipeline()[1]["CVE-1"].status, Status.FALSE_ALARM)

    def test_changed_advisory_goes_back_to_review(self):
        old = self.page()["CVE-1"]["basis"]
        self.post("false")
        self.write_cve("< 3.0.0")
        found = self.run_pipeline()[1]["CVE-1"]
        self.assertEqual(found.status, Status.NEEDS_REVIEW)
        self.assertIn("check again", found.reason)
        self.assertEqual(self.post("false", basis=old), 409)   # a page opened before the change

    def test_cannot_hide_an_affected_finding(self):
        self.assertEqual(self.post("false", cve_id="CVE-2"), 409)
        path = self.dir / "decisions.json"
        self.post("false")
        data = json.loads(path.read_text())
        entry = next(iter(data["decisions"].values()))
        data["decisions"][self.rows()["CVE-2"].key] = {**entry, "basis": self.page()["CVE-2"]["basis"]}
        path.write_text(json.dumps(data))
        self.assertEqual(self.run_pipeline()[1]["CVE-2"].status, Status.AFFECTED)

    def test_damaged_file_is_reported_and_kept(self):
        self.post("false")
        path = self.dir / "decisions.json"
        path.write_text("{broken")
        code, rows = self.run_pipeline()
        self.assertEqual((code, rows["CVE-1"].status), (2, Status.NEEDS_REVIEW))
        self.assertEqual(self.post("false"), 409)
        self.assertEqual(path.read_text(), "{broken")
        with self.assertRaises(DecisionError):
            Decisions(path)

    def test_other_sites_and_bad_requests_are_refused(self):
        for headers in ({"X-Token": "wrong"}, {"Origin": "https://evil.example"}, {"Host": "evil.example"}):
            self.assertEqual(self.post("false", headers=headers), 403, headers)
        self.assertEqual(self.post("false", reason=""), 409)
        self.assertEqual(self.post("maybe"), 409)
        self.assertEqual(self.post("false", key=5), 400)
        self.assertEqual(self.post("false", reason="x" * 20000), 400)
        req = urllib.request.Request(self.server.url, headers={"Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req)
        caught.exception.close()
        self.assertEqual(self.rows()["CVE-1"].status, Status.NEEDS_REVIEW)


class Reports(unittest.TestCase):
    BAD = "</style><script>alert(1)</script>"

    def report(self, project_name="", version="1.0.0"):
        ranges = [AffectedRange("p", "npm", start="1.0.0", end="1.2.0", fixed="1.2.0"),
                  AffectedRange("p", "npm", exact="9.0.0", parseable=False)]
        first = Advisory("CVE-2026-1", "nvd", self.BAD, "javascript:alert(1)", summary="## Impact\n" + self.BAD + " [x](http://y)",
                         severity="HIGH", ranges=ranges, cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N", cwes=["CWE-79"])
        # The first fix, 1.2.0, is itself affected by another advisory
        second = Advisory("CVE-2026-2", "nvd", "t", severity="LOW",
                          ranges=[AffectedRange("p", "npm", end="1.3.0", fixed="1.3.0")])
        projects = [Project(n, ".", [Dependency("p", "npm", version, direct=True)], [f"gap in {n}"]) for n in ("one", "secretapp")]
        found = [f for adv in (first, second) for p in projects for f in match(adv, p)]
        context = dashboard.collect("r", datetime.now(UTC), [], [first, second], projects, errors=["nvd: HTTP 503"])
        return export.Report(context, found, [first, second], project_name, self.BAD)

    def test_untrusted_text_is_escaped(self):
        html = export.to_html(self.report())
        self.assertNotIn("<script", html)
        self.assertNotIn('href="javascript', html)
        self.assertEqual(html.count("</style>"), 1)

    def test_suggested_version_is_clean_for_every_advisory(self):
        plan = self.report("one").plan()
        self.assertEqual([(p["version"], p["target"], p["count"], p["major"]) for p in plan], [("1.0.0", "1.3.0", 2, False)])

    def test_last_affected_version_without_a_named_fix(self):
        # Real case: form-data, "up to 4.0.6 is affected"
        adv = Advisory("CVE-3", "nvd", "t", ranges=[AffectedRange("p", "npm", start="4.0.0", end="4.0.6", end_inclusive=True)])
        p = Project("one", ".", [Dependency("p", "npm", "4.0.6")])
        context = dashboard.collect("r", datetime.now(UTC), [], [adv], [p])
        html = export.to_html(export.Report(context, match(adv, p), [adv]))
        self.assertIn("to a version above 4.0.6", html)
        self.assertIn("<td>Above 4.0.6</td>", html)

    def test_one_project_does_not_leak_another(self):
        report = self.report("one")
        for text in (export.to_html(report), export.to_cyclonedx(report)):
            self.assertIn("gap in one", text)
            self.assertNotIn("secretapp", text)
            self.assertIn("nvd: HTTP 503", text)
        with self.assertRaises(export.ExportError):
            self.report("three")

    def test_cyclonedx_says_what_is_known(self):
        data = json.loads(export.to_cyclonedx(self.report("one")))
        self.assertEqual((data["bomFormat"], data["specVersion"]), ("CycloneDX", "1.6"))
        v = data["vulnerabilities"][0]
        self.assertEqual((v["analysis"]["state"], v["cwes"], v["ratings"][0]["method"]), ("in_triage", [79], "CVSSv31"))
        self.assertEqual(data["components"][0]["purl"], "pkg:npm/p@1.0.0")
        refs = {c["bom-ref"] for c in data["components"]}
        self.assertTrue(all(x["affects"][0]["ref"] in refs for x in data["vulnerabilities"]))

    def test_no_findings_is_not_called_secure(self):
        html = export.to_html(self.report(version="5.0.0"))
        self.assertIn("does not prove that the project is secure", html)

    def test_pdf_without_a_browser_says_what_to_do(self):
        with mock.patch.object(export, "BROWSERS", []), mock.patch.object(export.shutil, "which", return_value=None), \
                mock.patch.dict(export.os.environ, {"REPORT_BROWSER": ""}):
            with self.assertRaisesRegex(export.ExportError, "Download the web page"):
                export.to_pdf("x")

    @unittest.skipIf(export.os.name == "nt", "uses a shell script as the browser")
    def test_pdf_comes_from_the_browser_even_if_it_does_not_exit(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d, "browser")
            fake.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in --print-to-pdf=*) '
                            'printf "%%PDF-1.7 %%%%EOF" > "${a#*=}";; esac; done\nexec sleep 60\n')
            fake.chmod(0o755)
            with mock.patch.dict(export.os.environ, {"REPORT_BROWSER": str(fake)}):
                self.assertEqual(export.to_pdf("x"), b"%PDF-1.7 %%EOF")
            with mock.patch.dict(export.os.environ, {"REPORT_BROWSER": str(Path(d, "missing"))}):
                with self.assertRaises(export.ExportError):
                    export.to_pdf("x")

    def test_new_source_fields_are_read(self):
        adv = parse_advisory(github("p", ["< 1.2.0"], cwes=[{"cwe_id": "CWE-79", "name": "x"}],
                                    cvss_severities={"cvss_v3": {"vector_string": None, "score": None},
                                                     "cvss_v4": {"vector_string": "CVSS:4.0/AV:N", "score": 8.7}}))
        self.assertEqual((adv.cvss_score, adv.cvss_vector, adv.cwes), (8.7, "CVSS:4.0/AV:N", ["CWE-79"]))
        nvd = parse_cve(cve("CVE-2019-10744"))
        self.assertEqual((nvd.cvss_score, nvd.ranges[0].fixed), (9.1, "4.17.12"))


class Patcher(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("patcher", ROOT / "pipeline" / "cve_patch_finder.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.mod.time = mock.Mock()
        out = contextlib.redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)

    def test_failed_lookup_is_not_clean(self):
        self.mod.http_get = lambda *a, **k: None
        version, _, verified = self.mod.smart_version_picker("lodash", "4.17.12", ["4.17.12", "4.17.21"], "4.17.21")
        self.assertEqual((version, verified), ("4.17.12", False))

    def test_github_query_uses_a_real_filter(self):
        urls = []
        self.mod.http_get = lambda url, **k: urls.append(url) or []
        self.mod.check_github_advisories("lodash", "4.17.4")
        self.assertIn("affects=lodash", urls[0])

    def test_other_products_are_ignored(self):
        self.mod.http_get = lambda *a, **k: {"vulnerabilities": [{"cve": cve("CVE-2019-10744")}]}
        self.assertEqual(self.mod.check_nvd_for_version("lodash", "4.17.21"), [])
        self.assertEqual(self.mod.check_nvd_for_version("lodash", "4.17.4"), ["CVE-2019-10744"])

    def test_missing_npm_is_a_failure(self):
        with mock.patch.object(self.mod.subprocess, "run", side_effect=FileNotFoundError("npm")):
            self.assertFalse(self.mod.run_tests("."))

    def test_is_prerelease(self):
        self.assertTrue(self.mod.is_prerelease("5.0.0-beta.3"))
        self.assertTrue(self.mod.is_prerelease("8.0.0-rc.6"))
        self.assertFalse(self.mod.is_prerelease("4.18.1"))

    def test_prereleases_are_skipped_by_default(self):
        self.mod.check_version_safe = lambda *a, **k: []   # treat every version as clean
        version, _, _ = self.mod.smart_version_picker(
            "x", "1.0.0", ["1.0.0", "2.0.0", "3.0.0-beta.1"], "2.0.0")
        self.assertEqual(version, "2.0.0")                 # the beta is not chosen

    def test_prereleases_allowed_when_already_on_one(self):
        self.mod.check_version_safe = lambda *a, **k: []
        version, _, _ = self.mod.smart_version_picker(
            "x", "1.0.0", ["1.0.0", "2.0.0", "3.0.0-beta.1"], "2.0.0", allow_prerelease=True)
        self.assertEqual(version, "3.0.0-beta.1")          # beta chosen only when allowed

    def test_incremental_keeps_passers_and_reverts_failers(self):
        targets = [
            {"package": "a", "installed": "1.0.0", "latest_safe": "2.0.0", "is_transitive": False, "label": "AUTO_PATCH"},
            {"package": "b", "installed": "1.0.0", "latest_safe": "2.0.0", "is_transitive": False, "label": "AUTO_PATCH"},
        ]
        with tempfile.TemporaryDirectory() as d:
            pkg_json = str(Path(d) / "package.json")
            Path(pkg_json).write_text(json.dumps({"dependencies": {"a": "1.0.0", "b": "1.0.0"}}), encoding="utf-8")
            # the fake suite fails whenever b has been bumped, and passes otherwise
            self.mod.run_tests = lambda app_dir: json.loads(Path(pkg_json).read_text())["dependencies"]["b"] == "1.0.0"
            kept, reverted = self.mod.apply_incrementally(pkg_json, d, targets)
            final = json.loads(Path(pkg_json).read_text())
        self.assertEqual(final["dependencies"]["a"], "2.0.0")   # a passed, so it stays
        self.assertEqual(final["dependencies"]["b"], "1.0.0")   # b failed, so it is reverted
        self.assertEqual((len(kept), len(reverted)), (1, 1))
        self.assertEqual(targets[1]["label"], "MANUAL")         # the failer is relabelled

    def test_pipeline_format_keeps_npm_and_drops_other_ecosystems(self):
        data = {"findings": [
            {"cve": "CVE-2019-10744", "package": "lodash", "ecosystem": "npm",
             "installed": "4.17.4", "fixed": "4.17.12", "severity": "critical", "title": "t"},
            {"cve": "CVE-X", "package": "flask", "ecosystem": "pypi",
             "installed": "1.0", "fixed": "2.0", "severity": "high", "title": "t"},
        ]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixes.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            vulns = self.mod.parse_pipeline_report(str(path))
        # pypi is dropped because the patcher only edits a Node package.json
        self.assertEqual([(v["package"], v["installed"], v["fix_hint"]) for v in vulns],
                         [("lodash", "4.17.4", "4.17.12")])


class Fixes(unittest.TestCase):
    """The bridge that hands AFFECTED findings from the pipeline to the patcher."""

    def store_with_findings(self):
        store = Store(":memory:")
        store.save_advisories([
            Advisory("CVE-A", "nvd", "lodash flaw",
                     ranges=[AffectedRange("lodash", "npm", end="4.17.12", fixed="4.17.12")]),
            Advisory("CVE-B", "nvd", "ejs flaw",
                     ranges=[AffectedRange("ejs", "npm", end="3.1.7")]),   # no named fix, use the end
        ])
        store.save_finding(Finding("CVE-A", "app", "lodash", "4.17.4", Status.AFFECTED, 1, "r", ecosystem="npm", direct=True), "")
        store.save_finding(Finding("CVE-B", "app", "ejs", "3.1.6", Status.AFFECTED, 1, "r", ecosystem="npm"), "")
        store.save_finding(Finding("CVE-C", "app", "qs", "6.5.1", Status.PROPOSED_SAFE, 1, "r", ecosystem="npm"), "")
        store.save_finding(Finding("CVE-D", "app", "tar", "4.4.19", Status.NEEDS_REVIEW, 3, "r", ecosystem="npm"), "")
        return store

    def test_only_affected_are_exported_with_a_fix_version(self):
        items = fixes.fix_items(self.store_with_findings())
        # proposed_safe and needs_review are left out; the end stands in for a missing fix
        self.assertEqual({(i["package"], i["fixed"]) for i in items},
                         {("lodash", "4.17.12"), ("ejs", "3.1.7")})

    def test_export_writes_a_patcher_readable_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixes.json"
            written = fixes.export(self.store_with_findings(), path)
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(len(written), 2)
        self.assertEqual(data["source"], "advisory_pipeline")
        self.assertEqual({f["package"] for f in data["findings"]}, {"lodash", "ejs"})


if __name__ == "__main__":
    unittest.main()
