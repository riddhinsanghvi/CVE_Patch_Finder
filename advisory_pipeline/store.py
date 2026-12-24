"""SQLite state: advisories, latest findings, checkpoints and an append-only run log."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Advisory, Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories(id TEXT PRIMARY KEY, source TEXT, first_seen TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS findings(key TEXT PRIMARY KEY, data TEXT, input_hash TEXT, updated TEXT, sent INTEGER DEFAULT 0, ticket TEXT);
CREATE TABLE IF NOT EXISTS checkpoints(feed TEXT PRIMARY KEY, until TEXT);
CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS log(at TEXT, run_id TEXT, event TEXT, detail TEXT);
"""


def now():
    return datetime.now(timezone.utc)


class Store:
    def __init__(self, path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        with self.db:                      # drop records from sources that were removed
            self.db.execute("DELETE FROM advisories WHERE source NOT IN ('nvd', 'github')")

    def log(self, run_id, event, **detail):
        with self.db:
            self.db.execute("INSERT INTO log VALUES(?,?,?,?)", (now().isoformat(), run_id, event, json.dumps(detail)))

    def save_advisories(self, advisories, checkpoint=None):
        """Advisories and their checkpoint are saved together or not at all."""
        with self.db:
            for a in advisories:
                self.db.execute("INSERT INTO advisories VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                                (a.id, a.source, now().isoformat(), json.dumps(a.to_dict())))
            if checkpoint:
                self.db.execute("INSERT OR REPLACE INTO checkpoints VALUES(?,?)", checkpoint)

    def replace_source(self, source, advisories):
        """For a source that returns its full list each time, so withdrawn entries go away."""
        keep = {a.id for a in advisories}
        gone = [(i,) for (i,) in self.db.execute("SELECT id FROM advisories WHERE source=?", (source,)) if i not in keep]
        with self.db:
            self.db.executemany("DELETE FROM advisories WHERE id=?", gone)
        self.save_advisories(advisories)

    def advisories(self):
        return [Advisory.from_dict(json.loads(r[0])) for r in self.db.execute("SELECT data FROM advisories ORDER BY id")]

    def has(self, advisory_id):
        return self.db.execute("SELECT 1 FROM advisories WHERE id=?", (advisory_id,)).fetchone() is not None

    def checkpoint(self, feed):
        row = self.db.execute("SELECT until FROM checkpoints WHERE feed=?", (feed,)).fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def set_meta(self, name, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (name, json.dumps(value)))

    def get_meta(self, name):
        row = self.db.execute("SELECT data FROM meta WHERE name=?", (name,)).fetchone()
        return json.loads(row[0]) if row else None

    def previous(self, key):
        row = self.db.execute("SELECT data, input_hash FROM findings WHERE key=?", (key,)).fetchone()
        return (Finding.from_dict(json.loads(row[0])), row[1]) if row else (None, None)

    def save_finding(self, finding, input_hash):
        """A changed finding goes into a new merge request. An unchanged one does not."""
        data = json.dumps(finding.to_dict(), sort_keys=True)
        with self.db:
            self.db.execute(
                "INSERT INTO findings(key,data,input_hash,updated) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                "sent=CASE WHEN data=excluded.data THEN sent ELSE 0 END, "
                "updated=CASE WHEN data=excluded.data THEN updated ELSE excluded.updated END, "
                "data=excluded.data, input_hash=excluded.input_hash",
                (finding.key, data, input_hash, now().isoformat()))

    def prune(self, keep):
        """Drops findings whose dependency or advisory no longer applies."""
        gone = [k for (k,) in self.db.execute("SELECT key FROM findings") if k not in keep]
        with self.db:
            self.db.executemany("DELETE FROM findings WHERE key=?", [(k,) for k in gone])
        return gone

    def findings(self, where="1=1"):
        return [Finding.from_dict(json.loads(r[0])) for r in
                self.db.execute(f"SELECT data FROM findings WHERE {where} ORDER BY key")]

    def mark(self, column, key, value):
        assert column in ("sent", "ticket")
        with self.db:
            self.db.execute(f"UPDATE findings SET {column}=? WHERE key=?", (value, key))
