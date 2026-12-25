"""Feature flags and the kill switch. Both fail closed.

Flags:        missing, broken or non-boolean values count as off.
Kill switch:  outside writes need a "run" permit that has not expired. A missing,
              broken or expired permit means stop. It is read again before every write.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

NAMES = ("agent", "gitlab_mr", "auto_ticket")


class WritesStopped(Exception):
    pass


def load_flags(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return {n: data.get(n) is True for n in NAMES}
    except (OSError, ValueError, AttributeError):
        return dict.fromkeys(NAMES, False)


class KillSwitch:
    MAX_HOURS = 24 * 7

    def __init__(self, path):
        self.path = Path(path)

    def allow(self, hours):
        if not 0 < hours <= self.MAX_HOURS:
            raise ValueError(f"hours must be between 0 and {self.MAX_HOURS}")
        until = datetime.now(timezone.utc) + timedelta(hours=hours)
        self._write({"state": "run", "until": until.isoformat()})
        return until

    def stop(self):
        self._write({"state": "stop"})

    def _write(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(self.path)

    def is_open(self, now=None):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data["state"] == "run" and (now or datetime.now(timezone.utc)) < datetime.fromisoformat(data["until"])
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def check(self):
        if not self.is_open():
            raise WritesStopped("kill switch is on: no valid run permit")
