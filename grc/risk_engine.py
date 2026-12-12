"""RESILIXAI-103..106: read-only assessment of registered inherent risks."""
from pathlib import Path

from grc.assess_risks import calculate_score, calculate_level, validate_assessment, ASSESSMENT_FIELDS
from grc.bia_risk_link import (
    BIA_PATH, RISK_PATH, RISK_FIELDS, IntegrationError, UnknownRiskError,
    load_records, unique_index, build_risk_contexts,
)


class RiskMappingError(ValueError):
    """A supplied risk identifier conflicts with the incident context."""


def api_risk_level(score: int) -> str:
    """Keep Sprint 1 storage unchanged; expose medium in Sprint 2."""
    level = calculate_level(score)
    return 'medium' if level == 'moderate' else level


def evaluate_risk(service_id: str, attack_type: str, risk_id: str | None = None,
                  *, risk_path: Path = RISK_PATH, bia_path: Path = BIA_PATH) -> dict:
    """Resolve an exact service/attack pair and recalculate its inherent score."""
    rows = load_records(risk_path, RISK_FIELDS | set(ASSESSMENT_FIELDS))
    by_id = unique_index(rows, 'risk_id')
    validate_assessment(rows)
    by_pair = {}
    for row in rows:
        key = (row['service_id'], row['attack_type'])
        if key in by_pair:
            raise IntegrationError('Ambiguous service/attack mapping')
        by_pair[key] = row

    if risk_id is not None:
        if risk_id not in by_id:
            raise UnknownRiskError('Unknown risk')
        row = by_id[risk_id]
        if (row['service_id'], row['attack_type']) != (service_id, attack_type):
            raise RiskMappingError('Risk and incident context mismatch')
    else:
        row = by_pair.get((service_id, attack_type))
        if row is None:
            raise UnknownRiskError('No risk for this service and attack')

    contexts = unique_index(build_risk_contexts(bia_path, risk_path), 'risk_id')
    context = contexts.get(row['risk_id'])
    probability, impact = int(row['probability']), int(row['impact'])
    score = calculate_score(probability, impact)
    if (context is None or context['risk_score'] != score
            or context['risk_level'] != calculate_level(score)
            or any(context[field] != row[field] for field in
                   ('service_id', 'asset_id', 'attack_type', 'risk_name'))):
        raise IntegrationError('Inconsistent GRC/BIA snapshot')

    return {
        'context': context,
        'assessment': {
            'probability': probability,
            'impact': impact,
            'risk_score': score,
            'risk_level': api_risk_level(score),
            'assessment_basis': 'inherent',
            'probability_rationale': row['probability_rationale'],
            'impact_rationale': row['impact_rationale'],
            'security_controls': row['security_controls'],
            'risk_owner': row['risk_owner'],
            'treatment_strategy': row['treatment_strategy'],
            'status': row['status'],
        },
    }
