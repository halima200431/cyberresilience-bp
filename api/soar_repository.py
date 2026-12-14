"""Additive SQLite storage owned by FastAPI, using the shared Database transactions.

Storage for simulated incidents, delivery audit and human decisions.
The calling route must authenticate and authorize the reviewer.
Repository tests alone do not prove authentication.
"""
import json
from datetime import datetime, timezone, timedelta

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
                CREATE TABLE IF NOT EXISTS soar_status_events (
                    status_event_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES soar_incidents(incident_id)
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
        """Persist an authenticated simulated human decision."""

        data = HumanDecision.model_validate(
            decision
        ).model_dump(mode='json')

        with self.database.connection(write=True) as conn:
            row = conn.execute(
                '''SELECT dispatch_status, decision_json,
                          dispatch_completed_at, workflow_status
                   FROM soar_incidents
                   WHERE incident_id=?''',
                (data['incident_id'],)
            ).fetchone()

            if row is None:
                raise Conflict('Incident does not exist')

            if row[1] is not None:
                previous = json.loads(row[1])

                fields = (
                    'incident_id',
                    'decider_id',
                    'decision',
                    'reason',
                    'simulation',
                    'execution_allowed',
                )

                if all(
                    previous[key] == data[key]
                    for key in fields
                ):
                    return previous, False

                raise Conflict('Final decision is immutable')

            if row[0] != 'accepted' or not row[2]:
                raise Conflict(
                    'A confirmed SOAR acknowledgement is required'
                )

            if row[3] not in (
                'acknowledged',
                'awaiting_approval',
            ):
                raise Conflict(
                    'Incident is not awaiting a decision'
                )

            acknowledged_at = datetime.fromisoformat(
                row[2].replace('Z', '+00:00')
            )

            deadline = acknowledged_at + timedelta(minutes=5)
            now = datetime.now(timezone.utc)

            if now >= deadline:
                raise Conflict('Human approval deadline expired')

            data['timestamp'] = now.isoformat(
                timespec='milliseconds'
            ).replace('+00:00', 'Z')

            encoded = canonical(data)

            status = (
                'approved_simulation'
                if data['decision'] == 'approved'
                else 'rejected_by_human'
            )

            conn.execute(
                '''UPDATE soar_incidents
                   SET decision_json=?, workflow_status=?
                   WHERE incident_id=?''',
                (
                    encoded,
                    status,
                    data['incident_id'],
                )
            )

            self._audit(
                conn,
                data['incident_id'],
                status,
                data['timestamp'],
            )

        return data, True

    def get_human_decision(self, incident_id):
        """Internal read; a public consultation contract remains to be agreed."""
        with self.database.connection() as conn:
            row = conn.execute('SELECT decision_json FROM soar_incidents WHERE incident_id=?',
                               (incident_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None


    def get_incident_status(self, incident_id):
        """Return the persisted incident and workflow state."""
        with self.database.connection() as conn:
            row = conn.execute(
                '''SELECT event_id, dispatch_status,
                          workflow_status, created_at,
                          dispatch_started_at,
                          dispatch_completed_at,
                          error_code, decision_json
                   FROM soar_incidents
                   WHERE incident_id=?''',
                (incident_id,)
            ).fetchone()

        if row is None:
            return None

        expires_at = None
        if row[1] == 'accepted' and row[5]:
            acknowledged_at = datetime.fromisoformat(
                row[5].replace('Z', '+00:00')
            )
            expires_at = (
                acknowledged_at + timedelta(minutes=5)
            ).isoformat(timespec='milliseconds').replace('+00:00', 'Z')

        return {
            'incident_id': incident_id,
            'event_id': row[0],
            'dispatch_status': row[1],
            'workflow_status': row[2],
            'created_at': row[3],
            'dispatch_started_at': row[4],
            'dispatch_completed_at': row[5],
            'approval_expires_at': expires_at,
            'error_code': row[6],
            'decision': json.loads(row[7]) if row[7] else None,
            'simulation': True,
            'execution_allowed': False,
        }


    def record_workflow_status(self, payload):
        """Persist a correlated simulated workflow status."""
        from .soar_schemas import WorkflowStatusRequest

        data = WorkflowStatusRequest.model_validate(
            payload
        ).model_dump(mode='json')

        encoded = canonical(data)

        with self.database.connection(write=True) as conn:
            previous = conn.execute(
                """SELECT payload_json, response_json
                   FROM soar_status_events
                   WHERE status_event_id=?""",
                (data['status_event_id'],)
            ).fetchone()

            if previous:
                if previous[0] != encoded:
                    raise Conflict('Status event identifier conflict')
                return json.loads(previous[1]), False

            row = conn.execute(
                """SELECT event_id, dispatch_status,
                          workflow_status, decision_json,
                          dispatch_completed_at
                   FROM soar_incidents
                   WHERE incident_id=?""",
                (data['incident_id'],)
            ).fetchone()

            if row is None:
                raise Conflict('Incident does not exist')

            if row[0] != data['event_id']:
                raise Conflict('Incident correlation mismatch')

            if row[1] != 'accepted' or not row[4]:
                raise Conflict('SOAR acknowledgement required')

            if row[3] is not None:
                raise Conflict('Final human decision is immutable')

            status = data['status']
            error_code = data['error_code']

            allowed = {
                'acknowledged': {
                    'awaiting_approval', 'expired', 'blocked'
                },
                'awaiting_approval': {
                    'expired', 'blocked'
                },
            }

            if status not in allowed.get(row[2], set()):
                raise Conflict('Invalid workflow transition')

            deadline = datetime.fromisoformat(
                row[4].replace('Z', '+00:00')
            ) + timedelta(minutes=5)

            now = datetime.now(timezone.utc)

            if status == 'awaiting_approval':
                if now >= deadline or error_code is not None:
                    raise Conflict('Invalid approval state')

            elif status == 'expired':
                if now < deadline:
                    raise Conflict('Approval deadline not reached')
                if error_code != 'APPROVAL_EXPIRED':
                    raise Conflict('Invalid expiration error code')

            elif status == 'blocked':
                if error_code not in (
                    'INVALID_HUMAN_DECISION',
                    'WORKFLOW_ERROR',
                ):
                    raise Conflict('Invalid workflow error code')

            stamp = utc_now()

            result = {
                'status_event_id': data['status_event_id'],
                'incident_id': data['incident_id'],
                'status': status,
                'recorded_at': stamp,
                'simulation': True,
                'execution_allowed': False,
            }

            conn.execute(
                """UPDATE soar_incidents
                   SET workflow_status=?, error_code=?
                   WHERE incident_id=?""",
                (status, error_code, data['incident_id'])
            )

            conn.execute(
                """INSERT INTO soar_status_events
                   (status_event_id, incident_id, payload_json,
                    response_json, recorded_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    data['status_event_id'],
                    data['incident_id'],
                    encoded,
                    canonical(result),
                    stamp,
                )
            )

            self._audit(
                conn, data['incident_id'],
                status, stamp, error_code
            )

        return result, True
