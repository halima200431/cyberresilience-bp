"""Local single-writer lock and delivery receipt store; never replays events."""
from contextlib import contextmanager
from pathlib import Path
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
