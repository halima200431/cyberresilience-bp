"""Additive SQLite storage owned by FastAPI, using the shared Database transactions.

Delivery/status fields are internal, not a new public status contract. Decision
storage is prepared for a future verified-identity adapter; no current route can
authorize a human decision. Tests using this layer do NOT prove authentication.
"""
import json
from datetime import datetime, timezone

from .database import canonical, Conflict
from .schemas import validator
from .soar_schemas import HumanDecision


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


class SoarRepository:
    def __init__(self, database):
        self.database = database

    def initialize(self):
        with self.database.connection(write=True) as conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS soar_incidents (
                    incident_id TEXT PRIMARY KEY, event_id TEXT UNIQUE NOT NULL,
                    alert_id TEXT UNIQUE NOT NULL, payload_json TEXT NOT NULL,
                    evaluation_json TEXT NOT NULL, created_at TEXT NOT NULL,
                    dispatch_status TEXT NOT NULL CHECK (dispatch_status IN
                        ('pending','disabled','dispatching','accepted','failed','unconfirmed')),
                    dispatch_started_at TEXT, dispatch_completed_at TEXT,
                    error_code TEXT, decision_json TEXT,
                    workflow_status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS soar_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL, status TEXT NOT NULL,
                    recorded_at TEXT NOT NULL, error_code TEXT
                );
            ''')

    @staticmethod
    def _audit(conn, incident_id, status, stamp, error_code=None):
        conn.execute('INSERT INTO soar_audit (incident_id,status,recorded_at,error_code) VALUES (?,?,?,?)',
                     (incident_id, status, stamp, error_code))

    @staticmethod
    def _matching(conn, payload):
        rows = conn.execute('SELECT payload_json FROM soar_incidents '
                            'WHERE incident_id=? OR event_id=? OR alert_id=?',
                            (payload['incident_id'], payload['event_id'], payload['alert_id'])).fetchall()
        if rows:
            if len(rows) != 1 or rows[0][0] != canonical(payload):
                raise Conflict('Incident identifiers already associated with different data')
            return json.loads(rows[0][0])
        return None

    def matching(self, payload):
        with self.database.connection() as conn:
            return self._matching(conn, payload)

    def create(self, payload, evaluation):
        validator('incident').validate(payload)
        # Only backend-owned evaluation data, no source-alert explanation URL,
        # transport configuration, headers, token or n8n resume link.
        snapshot = {key: evaluation[key] for key in ('context', 'assessment', 'opa_decision')}
        stamp = utc_now()
        with self.database.connection(write=True) as conn:
            old = self._matching(conn, payload)
            if old is not None:
                return old, False
            conn.execute('''INSERT INTO soar_incidents
                (incident_id,event_id,alert_id,payload_json,evaluation_json,created_at,
                 dispatch_status,workflow_status) VALUES (?,?,?,?,?,?,'pending','pending_dispatch')''',
                (payload['incident_id'], payload['event_id'], payload['alert_id'],
                 canonical(payload), canonical(snapshot), stamp))
            self._audit(conn, payload['incident_id'], 'created', stamp)
        return payload, True

    def get(self, incident_id):
        with self.database.connection() as conn:
            row = conn.execute('SELECT payload_json FROM soar_incidents WHERE incident_id=?',
                               (incident_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def claim_dispatch(self, incident_id, enabled):
        """Atomic reservation; never repeat an attempted delivery, even after restart."""
        with self.database.connection(write=True) as conn:
            row = conn.execute('SELECT payload_json,dispatch_status,dispatch_started_at '
                               'FROM soar_incidents WHERE incident_id=?', (incident_id,)).fetchone()
            if row is None or row[2] is not None or row[1] not in ('pending', 'disabled'):
                return None
            stamp = utc_now()
            if not enabled:
                if row[1] != 'disabled':
                    conn.execute("UPDATE soar_incidents SET dispatch_status='disabled' WHERE incident_id=?",
                                 (incident_id,))
                    self._audit(conn, incident_id, 'dispatch_disabled', stamp)
                return None
            conn.execute("UPDATE soar_incidents SET dispatch_status='dispatching', "
                         "workflow_status='dispatching',dispatch_started_at=? WHERE incident_id=?",
                         (stamp, incident_id))
            self._audit(conn, incident_id, 'dispatching', stamp)
            return json.loads(row[0])

    def finish_dispatch(self, incident_id, status, error_code=None):
        allowed = {
            ('accepted', None): 'acknowledged',
            ('failed', 'SOAR_CONFIG_INVALID'): 'dispatch_failed',
            ('failed', 'SOAR_HTTP_ERROR'): 'dispatch_failed',
            ('unconfirmed', 'SOAR_UNAVAILABLE'): 'delivery_unconfirmed',
            ('unconfirmed', 'SOAR_ACK_INVALID'): 'delivery_unconfirmed',
        }
        if (status, error_code) not in allowed:
            raise ValueError('Unsupported internal delivery result')
        stamp = utc_now()
        with self.database.connection(write=True) as conn:
            changed = conn.execute('UPDATE soar_incidents SET dispatch_status=?,workflow_status=?, '
                                   'dispatch_completed_at=?,error_code=? '
                                   "WHERE incident_id=? AND dispatch_status='dispatching'",
                                   (status, allowed[(status, error_code)], stamp, error_code, incident_id)).rowcount
            if changed != 1:
                raise Conflict('Invalid dispatch state transition')
            self._audit(conn, incident_id, status, stamp, error_code)

    def delivery_state(self, incident_id):
        """Internal inspection only; deliberately not exposed as a new wire contract."""
        with self.database.connection() as conn:
            row = conn.execute('SELECT dispatch_status,workflow_status,created_at,dispatch_started_at,'
                               'dispatch_completed_at,error_code FROM soar_incidents WHERE incident_id=?',
                               (incident_id,)).fetchone()
        if row is None:
            return None
        return dict(zip(('dispatch_status','workflow_status','created_at','dispatch_started_at',
                         'dispatch_completed_at','error_code'), row))

    def record_human_decision(self, decision):
        """Storage primitive only; caller must authenticate/authorize before calling.

        Currently unreachable from HTTP: no approved identity provider exists.
        No claim of verified identity is inferred from a JSON decider_id here.
        """
        data = HumanDecision.model_validate(decision).model_dump(mode='json')
        encoded = canonical(data)
        with self.database.connection(write=True) as conn:
            row = conn.execute('SELECT dispatch_status,decision_json FROM soar_incidents WHERE incident_id=?',
                               (data['incident_id'],)).fetchone()
            if row is None:
                raise Conflict('Incident does not exist')
            if row[1] is not None:
                if row[1] != encoded:
                    raise Conflict('Final decision is immutable')
                return json.loads(row[1]), False
            if row[0] != 'accepted':
                raise Conflict('A confirmed SOAR acknowledgement is required')
            status = 'approved_simulation' if data['decision'] == 'approved' else 'rejected_by_human'
            conn.execute('UPDATE soar_incidents SET decision_json=?,workflow_status=? WHERE incident_id=?',
                         (encoded, status, data['incident_id']))
            self._audit(conn, data['incident_id'], status, utc_now())
        return data, True

    def get_human_decision(self, incident_id):
        """Internal read; a public consultation contract remains to be agreed."""
        with self.database.connection() as conn:
            row = conn.execute('SELECT decision_json FROM soar_incidents WHERE incident_id=?',
                               (incident_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None
