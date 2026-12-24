"""Decisions a person made about "needs review" findings.

"true"   It is a real problem. The finding becomes affected.
"false"  It is a false alarm. The finding is ruled out by a person.

A decision is tied to what the person saw: the advisory text, its version ranges and
the installed version. If any of them changes, the decision no longer counts and the
finding goes back to review. A decision is never used on any other kind of finding, so
it cannot hide something the version check calls affected.
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import Status

FILE = "decisions.json"
VALUES = ("true", "false")


class DecisionError(Exception):
    pass


def basis(advisory, finding):
    """Identifies exactly what a decision was based on."""
    fields = ("package", "ecosystem", "start", "start_inclusive", "end", "end_inclusive", "exact", "parseable")
    ranges = sorted(json.dumps({k: getattr(r, k) for k in fields}, sort_keys=True) for r in advisory.ranges)
    seen = [advisory.id, advisory.summary, ranges, finding.project, finding.package, finding.version]
    return hashlib.sha256(json.dumps(seen).encode()).hexdigest()


class Decisions:
    def __init__(self, path):
        self.path = Path(path)
        self.items = {}
        if self.path.exists():
            try:
                items = json.loads(self.path.read_text(encoding="utf-8"))["decisions"]
                valid = all(d["value"] in VALUES and isinstance(d["reason"], str) and d["basis"] and d["at"]
                            for d in items.values())
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                raise DecisionError(f"{self.path} could not be read, so no decisions were used") from exc
            if not valid:
                raise DecisionError(f"{self.path} has an invalid entry, so no decisions were used")
            self.items = items

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"decisions": self.items}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def set(self, finding, seen, value, reason):
        reason = reason.strip()[:500]
        if value not in VALUES:
            raise DecisionError("the decision must be true or false")
        if value == "false" and len(reason) < 5:
            raise DecisionError("a false alarm needs a short reason")
        self.items[finding.key] = {"value": value, "reason": reason, "basis": seen,
                                   "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self._save()

    def remove(self, finding):
        if self.items.pop(finding.key, None):
            self._save()

    def apply(self, advisory, finding):
        """Updates the finding in place, only if it needs review."""
        saved = self.items.get(finding.key)
        if finding.status is not Status.NEEDS_REVIEW or not saved:
            return finding
        if saved["basis"] != basis(advisory, finding):
            finding.reason += f". Marked {saved['value']} on {saved['at'][:10]}, but the data has changed since, so check again"
            return finding
        finding.decision = {"value": saved["value"], "reason": saved["reason"], "at": saved["at"],
                            "before": finding.reason}
        real = saved["value"] == "true"
        finding.status = Status.AFFECTED if real else Status.FALSE_ALARM
        finding.reason = (f"Marked {'true, needs fixing' if real else 'false alarm'} by a person on {saved['at'][:10]}"
                          + (f": {saved['reason']}" if saved["reason"] else ""))
        return finding


def undo(finding):
    """Puts a finding back to how it was before a person decided."""
    if finding.decision:
        finding.status, finding.reason, finding.decision = Status.NEEDS_REVIEW, finding.decision["before"], None
    return finding
