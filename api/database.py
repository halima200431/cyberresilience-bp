from contextlib import contextmanager
from pathlib import Path
import json
import sqlite3


class Conflict(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=False)


class Database:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connection(self, write=False):
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            if write:
                conn.execute('BEGIN IMMEDIATE')
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS detections (
                    event_id TEXT PRIMARY KEY, detection_id TEXT UNIQUE NOT NULL,
                    request_json TEXT NOT NULL, result_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    event_id TEXT PRIMARY KEY, alert_id TEXT UNIQUE NOT NULL,
                    payload_json TEXT NOT NULL
                );
            ''')

    def record_detection(self, request, make_result):
        encoded = canonical(request)
        with self.connection(write=True) as conn:
            old = conn.execute('SELECT request_json, result_json FROM detections WHERE event_id=?', (request['event_id'],)).fetchone()
            if old:
                if old[0] != encoded:
                    raise Conflict('event_id already used with different detection data')
                return json.loads(old[1]), False
            if conn.execute('SELECT 1 FROM alerts WHERE event_id=?', (request['event_id'],)).fetchone():
                raise Conflict('event_id already associated with an alert')
            result = make_result()
            conn.execute('INSERT INTO detections VALUES (?, ?, ?, ?)', (request['event_id'], result['detection_id'], encoded, canonical(result)))
            if result['alert'] is not None:
                self._insert_alert(conn, result['alert'])
            return result, True

    def _insert_alert(self, conn, alert):
        try:
            conn.execute('INSERT INTO alerts VALUES (?, ?, ?)', (alert['event_id'], alert['alert_id'], canonical(alert)))
        except sqlite3.IntegrityError as exc:
            raise Conflict('event_id or alert_id already used') from exc

    def record_alert(self, alert):
        with self.connection(write=True) as conn:
            old = conn.execute('SELECT payload_json FROM alerts WHERE event_id=? OR alert_id=?', (alert['event_id'], alert['alert_id'])).fetchall()
            if old:
                if len(old) == 1 and old[0][0] == canonical(alert):
                    return json.loads(old[0][0]), False
                raise Conflict('event_id or alert_id already used with different alert data')
            # A benign RF result can subsequently be independently qualified by SOC.
            self._insert_alert(conn, alert)
            return alert, True

    def list_alerts(self):
        with self.connection() as conn:
            return [json.loads(row[0]) for row in conn.execute('SELECT payload_json FROM alerts ORDER BY rowid')]

    def get_alert(self, alert_id):
        with self.connection() as conn:
            row = conn.execute('SELECT payload_json FROM alerts WHERE alert_id=?', (alert_id,)).fetchone()
            return json.loads(row[0]) if row else None
