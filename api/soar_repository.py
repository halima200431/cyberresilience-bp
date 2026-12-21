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
    INCIDENT_CONTRACT = 'incident'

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
        validator(self.INCIDENT_CONTRACT).validate(payload)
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
                 dispatch_status,workflow_status) VALUES (?,?,?,?,?,? ,?,'pending_dispatch')''',
                (payload['incident_id'], payload['event_id'], payload['alert_id'],
                 canonical(payload), canonical(snapshot), stamp,
                 'disabled' if self.INCIDENT_CONTRACT == 'isolated-incident' else 'pending'))
            self._audit(conn, payload['incident_id'], 'created', stamp)
            if self.INCIDENT_CONTRACT == 'isolated-incident':
                self._audit(conn, payload['incident_id'], 'dispatch_disabled', stamp)
        return payload, True

    def get(self, incident_id):
        with self.database.connection() as conn:
            row = conn.execute('SELECT payload_json FROM soar_incidents WHERE incident_id=?',
                               (incident_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def claim_dispatch(self, incident_id, enabled, *, evaluation=None):
        """Atomic reservation; never repeat an attempted delivery, even after restart."""
        with self.database.connection(write=True) as conn:
            if evaluation is not None:
                pause=conn.execute('SELECT paused FROM studio_soar_settings_audit ORDER BY sequence DESC LIMIT 1').fetchone()
                if pause and pause[0]:
                    raise Conflict('Remises isolées suspendues')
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
            if evaluation is not None:
                conn.execute('UPDATE soar_incidents SET evaluation_json=? WHERE incident_id=?',
                             (canonical(evaluation), incident_id))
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
            if self.INCIDENT_CONTRACT == 'isolated-incident' and row[3] != 'awaiting_approval':
                raise Conflict('Attente de revue non confirmée par le workflow')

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


class IsolatedIncidents(SoarRepository):
    INCIDENT_CONTRACT = 'isolated-incident'

    """Isolated Studio SQLite repository with a separate approved delivery path."""
    APPLICATION_ID = 0x52534C44

    def initialize(self):
        path=self.database.path
        path.parent.mkdir(parents=True,exist_ok=True)
        self.check_storage()
        with self.database.connection(write=True) as conn:
            marker=conn.execute('PRAGMA application_id').fetchone()[0]
            if marker != self.APPLICATION_ID:
                if marker or conn.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone():
                    raise ValueError('Storage is not an isolated simulation database')
                conn.execute(f'PRAGMA application_id={self.APPLICATION_ID}')
        super().initialize()
        with self.database.connection(write=True) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS studio_approvals(
                incident_id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL,
                payload TEXT NOT NULL, approved_at TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS studio_soar_reports(
                incident_id TEXT PRIMARY KEY REFERENCES soar_incidents(incident_id),
                payload TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS studio_soar_settings_audit(
                sequence INTEGER PRIMARY KEY, actor TEXT NOT NULL, paused INTEGER NOT NULL,
                recorded_at TEXT NOT NULL)""")

    def paused(self):
        with self.database.connection() as conn:
            row = conn.execute('SELECT paused FROM studio_soar_settings_audit ORDER BY sequence DESC LIMIT 1').fetchone()
            return bool(row and row[0])

    def set_paused(self, actor, paused):
        self.check_storage()
        with self.database.connection(write=True) as conn:
            if conn.execute('PRAGMA application_id').fetchone()[0]!=self.APPLICATION_ID:
                raise ValueError('Invalid simulation storage identity')
            conn.execute('INSERT INTO studio_soar_settings_audit(actor,paused,recorded_at) VALUES (?,?,?)',
                         (actor, paused, utc_now()))

    def orchestration(self, incident_id):
        with self.database.connection() as conn:
            report=conn.execute('SELECT payload,recorded_at FROM studio_soar_reports WHERE incident_id=?',
                                (incident_id,)).fetchone()
            audit=conn.execute('SELECT status,recorded_at,error_code FROM soar_audit WHERE incident_id=? ORDER BY sequence',
                               (incident_id,)).fetchall()
            return dict(report=dict(json.loads(report[0]),recorded_at=report[1]) if report else None,
                        timeline=[dict(status=a,recorded_at=b,error_code=c) for a,b,c in audit])

    def dispatch_evaluation(self, incident_id):
        with self.database.connection() as conn:
            row=conn.execute("""SELECT evaluation_json FROM soar_incidents WHERE incident_id=?
                                AND dispatch_status IN ('dispatching','accepted')""",(incident_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def record_report(self, report):
        encoded=canonical(report)
        stamps=[datetime.fromisoformat(report[k].replace('Z','+00:00')) for k in (
            'verified_context_at','verified_opa_at','review_prepared_at','completed_at')]
        if stamps!=sorted(stamps) or stamps[-1]>datetime.now(timezone.utc)+timedelta(seconds=5):
            raise Conflict('Horodatages du compte rendu invalides')
        with self.database.connection(write=True) as conn:
            ident=report['incident_id']
            row=conn.execute("""SELECT event_id,workflow_status,dispatch_status,decision_json
                                FROM soar_incidents WHERE incident_id=?""",(ident,)).fetchone()
            if not row or tuple(row[:3])!=(report['event_id'],report['final_status'],'accepted'):
                raise Conflict('Compte rendu non corrélé à un état terminal')
            decision=json.loads(row[3]) if row[3] else None
            if report['final_status'] in ('approved_simulation','rejected_by_human'):
                expected='approved' if report['final_status']=='approved_simulation' else 'rejected'
                if not decision or decision['decision']!=expected:
                    raise Conflict('Décision humaine absente ou divergente')
            prior=conn.execute('SELECT payload,recorded_at FROM studio_soar_reports WHERE incident_id=?',(ident,)).fetchone()
            if prior:
                if prior[0]!=encoded:
                    raise Conflict('Compte rendu final immuable')
                return dict(report,recorded_at=prior[1])
            recorded_at=utc_now()
            conn.execute('INSERT INTO studio_soar_reports VALUES (?,?,?)',(ident,encoded,recorded_at))
            self._audit(conn,ident,'report_recorded',recorded_at)
            return dict(report,recorded_at=recorded_at)

    def check_storage(self):
        path=self.database.path
        if path.absolute()!=path.resolve() or path.is_symlink() or (
                path.exists() and (not path.is_file() or path.stat().st_nlink!=1)):
            raise ValueError('Unsafe simulation storage')
        for suffix in ('-wal','-shm','-journal'):
            sidecar=path.with_name(path.name+suffix)
            if sidecar.is_symlink() or (sidecar.exists() and
                                       (not sidecar.is_file() or sidecar.stat().st_nlink!=1)):
                raise ValueError('Unsafe simulation journal')

    def list_studio(self):
        self.check_storage()
        with self.database.connection() as conn:
            if conn.execute('PRAGMA application_id').fetchone()[0]!=self.APPLICATION_ID:
                raise ValueError('Invalid simulation storage identity')
            rows=conn.execute("""SELECT i.payload_json FROM soar_incidents i
                  JOIN studio_approvals a ON a.incident_id=i.incident_id
                  ORDER BY i.created_at DESC LIMIT 100""").fetchall()
        return [json.loads(row[0]) for row in rows]

    def approval(self, incident_id):
        self.check_storage()
        with self.database.connection() as conn:
            if conn.execute('PRAGMA application_id').fetchone()[0]!=self.APPLICATION_ID:
                raise ValueError('Invalid simulation storage identity')
            row=conn.execute('SELECT payload, approved_at FROM studio_approvals WHERE incident_id=?',
                             (incident_id,)).fetchone()
        return dict(json.loads(row[0]),approved_at=row[1]) if row else None

    def approve(self, incident_id, request_id, evidence):
        self.check_storage()
        with self.database.connection(write=True) as conn:
            if conn.execute('PRAGMA application_id').fetchone()[0]!=self.APPLICATION_ID:
                raise ValueError('Invalid simulation storage identity')
            row=conn.execute('SELECT payload FROM studio_approvals WHERE incident_id=? OR request_id=?',
                             (incident_id,request_id)).fetchall()
            encoded=canonical(evidence)
            if row:
                if len(row)!=1 or row[0][0]!=encoded:
                    raise Conflict('Approbation divergente ou déjà enregistrée')
                return
            conn.execute('INSERT INTO studio_approvals VALUES (?,?,?,?)',
                         (incident_id,request_id,encoded,utc_now()))


    def create(self, payload, evaluation):
        """Require persisted approval before isolated creation."""
        approval = self.approval(payload['incident_id'])

        if not approval:
            raise Conflict('Approbation prealable requise')

        if canonical(approval['incident']) != canonical(payload):
            raise Conflict('Incident different de celui approuve')

        if canonical(approval['evaluation']) != canonical(evaluation):
            raise Conflict('Evaluation differente de celle approuvee')

        return super().create(payload, evaluation)

    def claim_dispatch(self, incident_id, enabled):
        """Never authorize dispatch from the isolated repository."""
        if enabled is not False:
            raise Conflict('Dispatch interdit dans le depot isole')

        return super().claim_dispatch(incident_id, False)

    def claim_approved_dispatch(self, incident_id, enabled, evaluation):
        if enabled is not True or not self.approval(incident_id):
            raise Conflict('Remise isolée non autorisée')
        return super().claim_dispatch(incident_id, True, evaluation=evaluation)

    def create_approved(self, incident_id):
        approval=self.approval(incident_id)
        if not approval:
            raise Conflict('Approbation préalable requise')
        payload=approval['incident']
        result,_=self.create(payload,approval['evaluation'])
        self.claim_dispatch(incident_id,False)
        return result

    def read_studio(self, incident_id):
        approval=self.approval(incident_id)
        if not approval:
            return None
        incident=self.get(incident_id)
        delivery=self.delivery_state(incident_id) if incident else None
        sent=delivery and delivery['dispatch_started_at']
        return dict(approval=approval,incident=incident,
                    status=delivery['workflow_status'] if sent else
                    ('SIMULATION · Aperçu exclusivement' if incident else 'Approuvée · création à reprendre'),
                    soar=dict(mode='ISOLATED_SIMULATION' if sent else 'PREVIEW_ONLY',execution_allowed=False,
                              recommendation=approval['evaluation']['opa_decision']['recommended_action'],
                              attack_type=approval['incident']['attack_type'],
                              playbook=approval['playbook']))
