"""Read-only dashboard: one HTML file with no server, no outside requests and no controls.

Advisory text and file quotes are untrusted. They are stored as JSON data and put on
the page with textContent, never as HTML. A content security policy allows only the
one script and one stylesheet below, identified by their hash.
"""
import base64
import hashlib
import json
from pathlib import Path

ASSETS = Path(__file__).parent / "assets"


def build(run_id, created, findings, advisories, projects, unread=(), errors=(), waiting=0,
          flags=None, writes_open=False):
    text = {a.id: a for a in advisories}
    rows = []
    for f in findings:
        row, advisory = f.to_dict(), text.get(f.advisory_id)
        row["title"] = advisory.title if advisory else f.advisory_id
        row["source"] = advisory.source if advisory else ""
        row["summary"] = advisory.summary[:800] if advisory else ""
        rows.append(row)
    data = {
        "run_id": run_id, "created": created.isoformat(), "findings": rows,
        "projects": [{"name": p.name, "packages": len(p.dependencies), "warnings": p.warnings} for p in projects],
        "unread": [{"title": a.title, "why": a.unresolved, "url": a.url, "source": a.source} for a in unread],
        "errors": list(errors), "waiting": waiting, "advisories": len(advisories),
        "flags": flags or {}, "writes_open": writes_open,
    }
    css = (ASSETS / "dashboard.css").read_text(encoding="utf-8")
    js = (ASSETS / "dashboard.js").read_text(encoding="utf-8")
    page = (ASSETS / "dashboard.html").read_text(encoding="utf-8")
    # "<" is escaped so that no text can close the script tag early
    payload = json.dumps(data).replace("<", "\\u003c")
    parts = {"%CSS_HASH%": _hash(css), "%JS_HASH%": _hash(js), "%CSS%": css, "%JS%": js, "%DATA%": payload}
    for mark, value in parts.items():      # data goes in last, so its text is never searched for marks
        page = page.replace(mark, value, 1)
    return page


def _hash(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
