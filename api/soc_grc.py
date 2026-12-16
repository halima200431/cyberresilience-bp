"""RESILIXAI-126: bridge qualified, persisted SOC alerts to existing GRC/OPA.
No automatic promotion, incident persistence, or SOAR dispatch is performed.
"""
import json

from fastapi import Depends, Request
from jsonschema import ValidationError
from pydantic import BaseModel, ConfigDict, field_serializer

from .schemas import Alert, NonBlank, validator
from .proactive_contract import validate_surveillance
from .prealert_bridge import get_qualification_by_alert
from .risk_evaluation_schemas import RiskEvaluationRequest, RiskEvaluationResponse


class QualificationError(ValueError):
    """An alert is not an eligible, correlated simulated SOC qualification."""


def validate_v81_link(db, alert):
    """V8.1 alerts must explicitly refer to a stored, priority surveillance score.

    A shared backend token is not proof of a human identity. The SOC producer
    is responsible for qualification; this method checks correlation only.
    """
    is_v81 = alert['detector'] == 'gradient_boosting'
    if not is_v81:
        if alert['event_id'].startswith('v81-'):
            raise QualificationError('V8.1 event requires qualified V8.1 detector')
        return
    if (alert['model_version'] != '8.1' or alert['attack_type'] != 'WEB Reconnaissance'
            or alert['attack_type_source'] != 'soc_qualification'):
        raise QualificationError('Explicit V8.1 qualification required')
    with db.connection() as conn:
        row = conn.execute('SELECT payload_json FROM surveillance_v81 WHERE score_id=?',
                           (alert['event_id'],)).fetchone()
    if not row:
        raise QualificationError('Surveillance score not found')
    try:
        score = validate_surveillance(json.loads(row[0]))
    except (ValidationError, ValueError, TypeError, OverflowError, KeyError) as exc:
        raise QualificationError('Invalid stored surveillance score') from exc
    if (score['qualification_status'] != 'pending_review' or not score['priority']
            or score['service_id'] != alert['service_id']
            or score['decision_timestamp'] != alert['timestamp']
            or score['score'] != alert['attack_score']):
        raise QualificationError('Surveillance and qualified alert mismatch')


def validate_live_prealert_link(db, alert):
    """Validate a live-qualified prealert alert against stored qualification.

    Parallel path to validate_v81_link() for alerts created from live V8.1
    prealerts (ALT-LIVE- prefix). Checks the live_prealert_qualifications
    table instead of surveillance_v81.

    Does NOT bypass validate_v81_link — this is an alternative path
    for a different provenance.
    """
    if not alert['alert_id'].startswith('ALT-LIVE-'):
        raise QualificationError('Not a live-qualified prealert')
    if (alert['detector'] != 'gradient_boosting' or alert['model_version'] != '8.1'
            or alert['attack_type'] != 'WEB Reconnaissance'
            or alert['attack_type_source'] != 'soc_qualification'):
        raise QualificationError('Explicit V8.1 qualification required for live prealert')
    qual = get_qualification_by_alert(db, alert['alert_id'])
    if not qual:
        raise QualificationError('Live prealert qualification not found')
    if (qual['service_id'] != alert['service_id']
            or qual['trigger_score'] != alert['attack_score']):
        raise QualificationError('Live qualification and alert mismatch')


class SocEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    alert_id: NonBlank
    incident_id: NonBlank


class SocEvaluationResponse(RiskEvaluationResponse):
    source_alert: Alert
    # The common incident.schema.json remains authoritative for this object.
    soar_payload: dict | None

    @field_serializer("source_alert")
    def serialize_alert(self, value):
        return value.model_dump(mode="json", exclude_none=True)


def prepare_soar_payload(alert, result):
    """Project the exact 12 US-09 fields only for valid crisis recommendations."""
    decision = result['opa_decision']
    validator('opa-decision').validate(decision)
    for field in ('service_id', 'attack_type'):
        if decision[field] != alert[field] or decision[field] != result['context'][field]:
            raise ValueError('Decision correlation mismatch')
    if decision['risk_id'] != result['context']['risk_id'] or decision['source_severity'] != alert['severity']:
        raise ValueError('Decision correlation mismatch')
    if not (decision['escalation_required'] and decision['recommended_action'] == 'request_crisis_review'):
        return None
    payload = {k: alert[k] for k in ('schema_version', 'event_id', 'alert_id',
               'service_id', 'attack_type', 'severity', 'timestamp', 'simulation')}
    payload.update(incident_id=decision['incident_id'], risk_id=decision['risk_id'],
                   workflow_action=decision['recommended_action'], human_approval_required=True)
    validator('incident').validate(payload)
    return payload


def register_soc_grc(app, authorized, evaluate_registered_risk, ApiError, documented_errors):
    @app.post('/api/v1/grc/incidents/evaluate', response_model=SocEvaluationResponse,
              dependencies=[Depends(authorized)],
              responses=documented_errors(400, 401, 404, 422, 500, 502, 503))
    def evaluate_soc_incident(payload: SocEvaluationRequest, request: Request):
        db = request.app.state.database
        alert = db.get_alert(payload.alert_id)
        if alert is None:
            raise ApiError(404, 'NOT_FOUND', 'Qualified SOC alert not found')
        try:
            validator('alert').validate(alert)
            Alert.model_validate(alert)
            if alert['attack_type_source'] == 'unknown':
                raise QualificationError('Unknown attack type')
            # Route through correct validator based on alert provenance
            if alert['alert_id'].startswith('ALT-LIVE-'):
                validate_live_prealert_link(db, alert)
            else:
                validate_v81_link(db, alert)
        except (QualificationError, ValidationError, ValueError):
            raise ApiError(422, 'VALIDATION_ERROR', 'Invalid qualified SOC alert') from None
        evaluation = RiskEvaluationRequest(incident_id=payload.incident_id,
            service_id=alert['service_id'], attack_type=alert['attack_type'],
            severity=alert['severity'], simulation=True)
        # Reuse the Sprint 2 backend implementation, including its error mapping.
        result = evaluate_registered_risk(evaluation, request).model_dump(mode='json')
        try:
            if result['opa_decision']['incident_id'] != payload.incident_id:
                raise ValueError('Incident correlation mismatch')
            soar_payload = prepare_soar_payload(alert, result)
        except (ValidationError, ValueError, KeyError):
            raise ApiError(502, 'UPSTREAM_ERROR', 'Invalid correlated decision') from None
        return SocEvaluationResponse(**result, source_alert=alert, soar_payload=soar_payload)

    # Reuse by incident creation without changing this read-only route's behavior.
    return evaluate_soc_incident
