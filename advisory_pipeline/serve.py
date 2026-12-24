"""Local dashboard with True and False buttons.

Only reachable from this computer. Other websites open in the same browser cannot use
it: the Host header must be the local address, and saving needs a random token that
only this page contains. It can save review decisions and make reports, and nothing else.
"""
import hmac
import json
import secrets
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import dashboard
from .decisions import DecisionError, Decisions, basis, undo
from .export import ExportError, Report, export
from .models import Status
from .pipeline import grouped, merged
from .store import Store, now

MAX_BODY = 10_000


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state, port=0):
        super().__init__(("127.0.0.1", port), Handler)
        self.state, self.token, self.lock = Path(state), secrets.token_urlsafe(32), threading.Lock()
        self.host = f"127.0.0.1:{self.server_port}"
        self.url = f"http://{self.host}/"


def current(store, token=""):
    """The page data from the last run, with findings as they are now."""
    data = store.get_meta("dashboard")
    if not data:
        raise DecisionError("there are no results yet, use the run command first")
    advisories = [merged(i, g) for i, g in grouped(store.advisories()).items()]
    data["findings"], data["token"] = dashboard.rows(store.findings(), advisories), token
    return data


def decide(state, body):
    """Saves one decision and returns the updated row."""
    store = Store(Path(state) / "advisories.db")
    try:
        finding, digest = store.previous(body["key"])
        group = next((merged(i, g) for i, g in grouped(store.advisories()).items()
                      if finding and i == finding.advisory_id), None)
        if group is None:
            raise DecisionError("this finding no longer exists, reload the page")
        undo(finding)
        if finding.status is not Status.NEEDS_REVIEW:
            raise DecisionError("only findings that need review can be marked")
        seen = basis(group, finding)
        if body["basis"] != seen:
            raise DecisionError("the advisory has changed, reload the page and check it again")
        decisions = Decisions(store.get_meta("decisions_path"))
        if body["value"] == "undo":
            decisions.remove(finding)
        else:
            decisions.set(finding, seen, body["value"], body["reason"])
            decisions.apply(group, finding)
        store.save_finding(finding, digest)
        store.log(now().strftime("%Y%m%d-%H%M%S"), "decision", key=finding.key, value=body["value"], reason=body["reason"])
        (Path(state) / "dashboard.html").write_text(dashboard.page(current(store)), encoding="utf-8")
        return dashboard.rows([finding], [group])[0]
    finally:
        store.db.close()


def make_report(state, project, kind, prepared_by):
    store = Store(Path(state) / "advisories.db")
    try:
        context = store.get_meta("dashboard")
        if not context:
            raise ExportError("there are no results yet, use the run command first")
        advisories = [merged(i, g) for i, g in grouped(store.advisories()).items()]
        return export(Report(context, store.findings(), advisories, project, prepared_by), kind)
    finally:
        store.db.close()


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def reply(self, code, body, kind="application/json", filename=""):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        for name, value in (("Content-Type", kind if kind == "application/pdf" else f"{kind}; charset=utf-8"), ("Content-Length", str(len(raw))),
                            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("Content-Security-Policy", "frame-ancestors 'none'"),
                            ("Cross-Origin-Resource-Policy", "same-origin")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.headers.get("Host") != self.server.host:
            return self.reply(403, "{}")
        if self.path != "/":
            return self.reply(404, "{}")
        store = Store(self.server.state / "advisories.db")
        try:
            self.reply(200, dashboard.page(current(store, self.server.token)), "text/html")
        except DecisionError as exc:
            self.reply(409, str(exc), "text/plain")
        finally:
            store.db.close()

    def do_POST(self):
        origin, length = self.headers.get("Origin"), self.headers.get("Content-Length", "")
        token = self.headers.get("X-Token", "").encode()
        if (self.headers.get("Host") != self.server.host or origin not in (None, f"http://{self.server.host}")
                or not hmac.compare_digest(token, self.server.token.encode())):
            return self.reply(403, json.dumps({"error": "refused, reload the page"}))
        if self.path not in ("/decide", "/report") or not length.isdigit() or int(length) > MAX_BODY:
            return self.reply(400, json.dumps({"error": "bad request"}))
        try:
            body = json.loads(self.rfile.read(int(length)))
            wanted = ("key", "basis", "value", "reason") if self.path == "/decide" else ("project", "format", "prepared_by")
            if not isinstance(body, dict) or not all(isinstance(body.get(k), str) for k in wanted):
                raise ValueError
            if self.path == "/report":
                name, kind, raw = make_report(self.server.state, body["project"], body["format"], body["prepared_by"])
                return self.reply(200, raw, kind, name)
            with self.server.lock:
                row = decide(self.server.state, body)
        except (DecisionError, ExportError) as exc:
            return self.reply(409, json.dumps({"error": str(exc)}))
        except ValueError:
            return self.reply(400, json.dumps({"error": "bad request"}))
        except Exception:                  # a bug: say so on the page, with the details in the terminal
            traceback.print_exc()
            return self.reply(500, json.dumps({"error": "something went wrong, see the terminal for details"}))
        self.reply(200, json.dumps(row))

    def log_message(self, *args):
        pass
