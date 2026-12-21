"""RESILIX prealert-to-SOC bridge: live prealert qualification and provenance.

New module that creates a parallel qualification path for live V8.1 prealerts.
Live prealerts are stored in bank_review.sqlite3 and have a different provenance
than historical replayed scores (stored in surveillance_v81).

This module:
- Stores confirmed live prealert qualifications in the main resilix.sqlite3
- Creates SOC alerts with live provenance (detector='gradient_boosting', attack_type_source='live_prealert_qualification')
- Maintains persistent link between prealert review key and SOC alert
- Prevents duplicate qualifications

Does NOT:
- Bypass validate_v81_link() for historical scores
- Modify ML models or thresholds
- Create scores in surveillance_v81
- Trigger any automatic action
"""
import hashlib
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .database import canonical, Conflict
from .schemas import NonBlank, Service, Severity, Alert, valid_timestamp


# ---------------------------------------------------------------------------
# Pydantic models for the qualification request / response
# ---------------------------------------------------------------------------

class PrealertQualificationRequest(BaseModel):
    """Request to confirm a live prealert and produce a qualified SOC alert."""
    model_config = ConfigDict(extra='forbid', strict=True)

    review_key: NonBlank
    severity: Severity
    service_id: Service
    justification: NonBlank
    simulation: Literal[True]

    @field_validator('simulation', mode='before')
    @classmethod
    def simulation_only(cls, v):
        if v is not True:
            raise ValueError('Simulation must be true')
        return v


class PrealertQualificationResponse(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    qualification_id: NonBlank
    review_key: NonBlank
    alert_id: NonBlank
    event_id: NonBlank
    severity: Severity
    service_id: Service
    trigger_score: float
    trigger_window_utc: NonBlank
    qualified_at: NonBlank
    simulation: Literal[True]
    provenance: Literal['live_prealert_qualification']


# ---------------------------------------------------------------------------
# Qualification persistence (uses main resilix.sqlite3 via Database)
# ---------------------------------------------------------------------------

def initialize_prealert_qualifications(database):
    """Create the live_prealert_qualifications table if it doesn't exist."""
    with database.connection(write=True) as conn:
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS live_prealert_qualifications (
                qualification_id TEXT PRIMARY KEY,
                review_key TEXT UNIQUE NOT NULL,
                alert_id TEXT UNIQUE NOT NULL,
                event_id TEXT UNIQUE NOT NULL,
                severity TEXT NOT NULL,
                service_id TEXT NOT NULL,
                trigger_score REAL NOT NULL,
                trigger_window_utc TEXT NOT NULL,
                candidate_json TEXT NOT NULL,
                justification TEXT NOT NULL,
                qualified_at TEXT NOT NULL,
                simulation INTEGER NOT NULL DEFAULT 1
            );
        ''')


def _digest(*parts):
    return hashlib.sha256(
        json.dumps(parts, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    ).hexdigest()[:24]


def qualify_live_prealert(database, bank_review_module, request: PrealertQualificationRequest):
    """
    Confirm a live prealert and produce a qualified SOC alert.

    Steps:
    1. Read the prealert entry from bank_review journal
    2. Validate it is a genuine review candidate with score above threshold
    3. Check no duplicate qualification exists
    4. Create qualification record
    5. Return alert data for SOC registration

    Returns (qualification_response, alert_payload, created: bool)
    """
    from .v81_review_signal import THRESHOLD

    # 1. Read the prealert from local journal
    entry = bank_review_module.read_case(request.review_key)
    if not entry:
        raise ValueError('Préalerte introuvable dans le journal de revue')
    qualification=(entry.get('qualification') or {}).get('qualification') or {}
    if (entry['decision']!='En investigation'
            or qualification.get('attack_type')!='WEB Reconnaissance'
            or request.service_id!='SVC-PORTAL-DEMO'
            or not bank_review_module.eligible_review(request.review_key,entry)):
        raise ValueError('Qualification humaine WEB et preuves de la préalerte requises')

    review = entry.get('review', {})
    candidate = review.get('candidate', {})

    # 2. Validate the entry is a genuine review candidate
    if not candidate:
        raise ValueError('Aucun candidat de revue associé à cette préalerte')

    trigger_score = candidate.get('trigger_score')
    trigger_window = candidate.get('trigger_window_utc')
    candidate_id = candidate.get('candidate_id')

    if not trigger_score or not trigger_window or not candidate_id:
        raise ValueError('Données du candidat de revue incomplètes')

    if not isinstance(trigger_score, (int, float)) or not math.isfinite(trigger_score):
        raise ValueError('Score du candidat invalide')

    if trigger_score <= THRESHOLD:
        raise ValueError('Score du candidat inférieur ou égal au seuil')

    # 3. Generate deterministic IDs from the candidate
    qualification_id = 'QUAL-LIVE-' + _digest(candidate_id, request.review_key)
    event_id = 'EVT-LIVE-' + _digest(candidate_id)
    alert_id = 'ALT-LIVE-' + _digest(event_id)

    stamp = datetime.now(timezone.utc).isoformat(
        timespec='milliseconds'
    ).replace('+00:00', 'Z')

    def build_alert(at):
        return Alert.model_validate(dict(
            schema_version='1.0',
            event_id=event_id,
            alert_id=alert_id,
            detector='gradient_boosting',
            model_version='8.1',
            predicted_label='ATTACK',
            attack_score=trigger_score,
            severity=request.severity,
            service_id=request.service_id,
            attack_type='WEB Reconnaissance',
            attack_type_source='soc_qualification',
            timestamp=at,
            simulation=True,
        )).model_dump(mode='json', exclude_none=True)

    alert_payload=build_alert(stamp)
    # 4. Check for existing qualification (idempotent)
    with database.connection(write=True) as conn:
        existing = conn.execute(
            'SELECT qualification_id, alert_id, event_id FROM live_prealert_qualifications WHERE review_key=?',
            (request.review_key,)
        ).fetchone()

        if existing:
            # Idempotent: return existing
            qual_row = conn.execute(
                'SELECT * FROM live_prealert_qualifications WHERE qualification_id=?',
                (existing[0],)
            ).fetchone()
            if qual_row:
                if ((qual_row[4],qual_row[5],qual_row[6],qual_row[7],qual_row[9]) !=
                        (request.severity,request.service_id,trigger_score,trigger_window,request.justification)
                        or tuple(existing)!=(qualification_id,alert_id,event_id)):
                    raise Conflict('Qualification divergente')
                resp = PrealertQualificationResponse(
                    qualification_id=existing[0],
                    review_key=request.review_key,
                    alert_id=existing[1],
                    event_id=existing[2],
                    severity=request.severity,
                    service_id=request.service_id,
                    trigger_score=trigger_score,
                    trigger_window_utc=trigger_window,
                    qualified_at=qual_row[10],  # qualified_at column
                    simulation=True,
                    provenance='live_prealert_qualification',
                )
                # Recover a pre-existing partial bridge write using its original timestamp.
                rows=conn.execute('SELECT payload_json FROM alerts WHERE event_id=? OR alert_id=?',
                                  (event_id,alert_id)).fetchall()
                expected=build_alert(qual_row[10])
                if not rows:
                    database._insert_alert(conn,expected)
                elif len(rows)!=1 or rows[0][0]!=canonical(expected):
                    raise Conflict('Alerte associée divergente')
                return resp, None, False

        # Also check by alert_id to prevent cross-key duplicates
        existing_alert = conn.execute(
            'SELECT review_key FROM live_prealert_qualifications WHERE alert_id=?',
            (alert_id,)
        ).fetchone()
        if existing_alert:
            raise Conflict('Cette préalerte a déjà été qualifiée sous une autre clé de revue')

        # 5. Store the qualification
        conn.execute(
            '''INSERT INTO live_prealert_qualifications
                (qualification_id, review_key, alert_id, event_id, severity, service_id,
                 trigger_score, trigger_window_utc, candidate_json, justification, qualified_at, simulation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)''',
            (qualification_id, request.review_key, alert_id, event_id,
             request.severity, request.service_id, trigger_score,
             trigger_window, canonical(dict(candidate,review_qualification=entry['qualification'])),
             request.justification, stamp)
        )
        database._insert_alert(conn,alert_payload)

    resp = PrealertQualificationResponse(
        qualification_id=qualification_id,
        review_key=request.review_key,
        alert_id=alert_id,
        event_id=event_id,
        severity=request.severity,
        service_id=request.service_id,
        trigger_score=trigger_score,
        trigger_window_utc=trigger_window,
        qualified_at=stamp,
        simulation=True,
        provenance='live_prealert_qualification',
    )

    return resp, alert_payload, True


def get_qualification_by_alert(database, alert_id: str):
    """Look up a live prealert qualification by its alert_id."""
    with database.connection() as conn:
        row = conn.execute(
            '''SELECT qualification_id, review_key, alert_id, event_id,
                      severity, service_id, trigger_score, trigger_window_utc,
                      candidate_json, justification, qualified_at
               FROM live_prealert_qualifications WHERE alert_id=?''',
            (alert_id,)
        ).fetchone()
    if not row:
        return None
    return {
        'qualification_id': row[0],
        'review_key': row[1],
        'alert_id': row[2],
        'event_id': row[3],
        'severity': row[4],
        'service_id': row[5],
        'trigger_score': row[6],
        'trigger_window_utc': row[7],
        'candidate': json.loads(row[8]),
        'justification': row[9],
        'qualified_at': row[10],
        'provenance': 'live_prealert_qualification',
        'simulation': True,
    }


def register_prealert_routes(app, authorized, ApiError, documented_errors):
    """Register the live prealert qualification endpoint."""
    from fastapi import Depends, Request

    @app.post('/api/v1/prealerts/qualify', status_code=201,
              response_model=PrealertQualificationResponse,
              dependencies=[Depends(authorized)],
              responses=documented_errors(400, 401, 404, 409, 422, 500, 503))
    def qualify_prealert(payload: PrealertQualificationRequest, request: Request):
        from app import bank_review
        db = request.app.state.database
        try:
            resp, _, _ = qualify_live_prealert(db, bank_review, payload)
        except ValueError as exc:
            raise ApiError(422, 'VALIDATION_ERROR', str(exc)) from None
        except Conflict as exc:
            raise ApiError(409, 'CONFLICT', str(exc)) from None

        return resp

    @app.get('/api/v1/prealerts/qualifications',
             dependencies=[Depends(authorized)],
             responses=documented_errors(401, 500, 503))
    def list_quals(request: Request):
        return list_qualifications(request.app.state.database)

    return qualify_prealert


def list_qualifications(database, limit=100):
    """List all live prealert qualifications."""
    with database.connection() as conn:
        rows = conn.execute(
            '''SELECT qualification_id, review_key, alert_id, event_id,
                      severity, service_id, trigger_score, trigger_window_utc,
                      qualified_at
               FROM live_prealert_qualifications
               ORDER BY qualified_at DESC LIMIT ?''',
            (limit,)
        ).fetchall()
    return [
        {
            'qualification_id': r[0],
            'review_key': r[1],
            'alert_id': r[2],
            'event_id': r[3],
            'severity': r[4],
            'service_id': r[5],
            'trigger_score': r[6],
            'trigger_window_utc': r[7],
            'qualified_at': r[8],
            'provenance': 'live_prealert_qualification',
        }
        for r in rows
    ]
