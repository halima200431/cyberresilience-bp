"""Local single-writer lock and delivery receipt store; never replays events."""
from contextlib import contextmanager
from pathlib import Path
import json
import os
import sqlite3

@contextmanager
def single_writer(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a+b') as f:
        if path.stat().st_size == 0:
            f.write(b'0'); f.flush()
        f.seek(0)
        if os.name == 'nt':
            import msvcrt
            try: msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError: raise RuntimeError('Collector already running or lock unavailable') from None
        else:
            import fcntl
            try: fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError: raise RuntimeError('Collector already running or lock unavailable') from None
        try:
            yield
        finally:
            f.seek(0)
            if os.name == 'nt': msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else: fcntl.flock(f.fileno(), fcntl.LOCK_UN)

class Receipts:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('pending','accepted','unconfirmed_closed')))")
        self.db.commit()
    def __enter__(self): return self
    def __exit__(self, *args): self.db.close()
    def unresolved(self):
        return self.db.execute("SELECT count(*) FROM deliveries WHERE state='pending'").fetchone()[0]
    def begin(self, event_id):
        with self.db:
            cur = self.db.execute("INSERT OR IGNORE INTO deliveries VALUES (?, 'pending')", (event_id,))
        return cur.rowcount == 1
    def accepted(self, event_id):
        with self.db:
            cur = self.db.execute("UPDATE deliveries SET state='accepted' WHERE id=? AND state='pending'", (event_id,))
            if cur.rowcount != 1: raise RuntimeError('Unexpected receipt state')

    def has_delivery(self, event_id):
        return self.db.execute("SELECT 1 FROM deliveries WHERE id=?", (event_id,)).fetchone() is not None

    def begin_batch(self, event_ids):
        # A conflict rolls back the whole batch before any network transmission.
        with self.db:
            self.db.executemany("INSERT INTO deliveries VALUES (?, 'pending')",
                                ((event_id,) for event_id in event_ids))

    def accept_batch(self, event_ids):
        with self.db:
            result = self.db.executemany(
                "UPDATE deliveries SET state='accepted' WHERE id=? AND state='pending'",
                ((event_id,) for event_id in event_ids))
            if result.rowcount != len(event_ids):
                raise RuntimeError('Unexpected receipt state')

    def suricata_cursor(self):
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS suricata_checkpoint "
                            "(slot INTEGER PRIMARY KEY CHECK(slot = 1), payload TEXT NOT NULL)")
        row = self.db.execute("SELECT payload FROM suricata_checkpoint WHERE slot=1").fetchone()
        return json.loads(row[0]) if row else None

    def save_suricata_cursor(self, cursor):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO suricata_checkpoint VALUES (1, ?)",
                            (json.dumps(cursor),))

    def tstat_cursor(self):
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS tstat_checkpoint "
                            "(slot INTEGER PRIMARY KEY CHECK(slot = 1), payload TEXT NOT NULL)")
        row = self.db.execute("SELECT payload FROM tstat_checkpoint WHERE slot=1").fetchone()
        return json.loads(row[0]) if row else None

    def save_tstat_cursor(self, cursor):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO tstat_checkpoint VALUES (1, ?)",
                            (json.dumps(cursor),))

    def wazuh_cursor(self):
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS wazuh_checkpoint "
                            "(slot INTEGER PRIMARY KEY CHECK(slot = 1), payload TEXT NOT NULL)")
        row = self.db.execute("SELECT payload FROM wazuh_checkpoint WHERE slot=1").fetchone()
        return json.loads(row[0]) if row else None

    def save_wazuh_cursor(self, cursor):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO wazuh_checkpoint VALUES (1, ?)",
                            (json.dumps(cursor),))

    def aminer_cursor(self):
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS aminer_checkpoint "
                            "(slot INTEGER PRIMARY KEY CHECK(slot = 1), payload TEXT NOT NULL)")
        row = self.db.execute("SELECT payload FROM aminer_checkpoint WHERE slot=1").fetchone()
        return json.loads(row[0]) if row else None

    def save_aminer_cursor(self, cursor):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO aminer_checkpoint VALUES (1, ?)",
                            (json.dumps(cursor),))
