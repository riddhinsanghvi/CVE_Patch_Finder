"""Dashboard: one HTML file with no outside requests.

As a file it is read only. The serve command shows the same page with True and False
buttons, by adding a token to the data.

Advisory text and file quotes are untrusted. They are stored as JSON data and put on
the page with textContent, never as HTML. A content security policy allows only the
one script and one stylesheet below, identified by their hash.
"""
import base64
import hashlib
import json
from pathlib import Path

from .decisions import basis

ASSETS = Path(__file__).parent / "assets"


def rows(findings, advisories):
    text, out = {a.id: a for a in advisories}, []
    for f in findings:
        row, advisory = f.to_dict(), text.get(f.advisory_id)
        row["key"] = f.key
        row["title"] = advisory.title if advisory else f.advisory_id
        row["summary"] = advisory.summary[:800] if advisory else ""
        row["basis"] = basis(advisory, f) if advisory else ""
        out.append(row)
    return out


def collect(run_id, created, findings, advisories, projects, unread=(), errors=(), waiting=0,
            flags=None, writes_open=False):
    return {
        "run_id": run_id, "created": created.isoformat(), "findings": rows(findings, advisories),
        "projects": [{"name": p.name, "packages": len(p.dependencies), "warnings": p.warnings} for p in projects],
        "unread": [{"title": a.title, "why": a.unresolved, "url": a.url, "source": a.source} for a in unread],
        "errors": list(errors), "waiting": waiting, "advisories": len(advisories),
        "flags": flags or {}, "writes_open": writes_open,
    }


def page(data):
    css = (ASSETS / "dashboard.css").read_text(encoding="utf-8")
    js = (ASSETS / "dashboard.js").read_text(encoding="utf-8")
    html = (ASSETS / "dashboard.html").read_text(encoding="utf-8")
    # "<" is escaped so that no text can close the script tag early
    payload = json.dumps(data).replace("<", "\\u003c")
    parts = {"%CSS_HASH%": _hash(css), "%JS_HASH%": _hash(js), "%CSS%": css, "%JS%": js, "%DATA%": payload}
    for mark, value in parts.items():      # data goes in last, so its text is never searched for marks
        html = html.replace(mark, value, 1)
    return html


def _hash(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
