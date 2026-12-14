"""Optional read-only business priority API; no changes to US-09 or dispatch."""
from typing import Annotated, Literal

import httpx
from fastapi import Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .opa_client import OPAInvalidDecision, OPAUnavailable
from .risk_evaluation_schemas import RiskEvaluationRequest, RiskEvaluationResponse
from .soc_grc import SocEvaluationRequest, SocEvaluationResponse
from .schemas import NonBlank, Service


class BusinessPriority(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    status: Literal['ok']
    policy_version: Literal['0.1.0']
    incident_id: NonBlank
    risk_id: NonBlank
    service_id: Service
    priority: Literal['P1', 'P2', 'P3', 'P4']
    reason: NonBlank
    risk_score: Annotated[int, Field(ge=1, le=25)]
    business_criticality: Annotated[int, Field(ge=1, le=5)]
    rto_minutes: Annotated[int, Field(ge=1)]
    rpo_minutes: Annotated[int, Field(ge=0)]
    recommended_action: Literal['continue_monitoring', 'request_analyst_review', 'request_crisis_review']
    escalation_required: bool
    human_approval_required: Literal[True]
    execution_allowed: Literal[False]
    simulation: Literal[True]


class PrioritizedRisk(RiskEvaluationResponse):
    business_priority: BusinessPriority


class PrioritizedIncident(SocEvaluationResponse):
    business_priority: BusinessPriority


def evaluate_priority(client, evaluation):
    """Only send the server-generated evaluation to the separate OPA policy."""
    payload = evaluation.model_dump(mode='json')
    payload = {key: payload[key] for key in ('context', 'assessment', 'opa_decision')}
    try:
        with httpx.Client(timeout=client.timeout, transport=client.transport,
                          follow_redirects=False, trust_env=False) as http:
            response = http.post(client.base_url + '/v1/data/resilix/priority/decision',
                                 json={'input': payload})
    except httpx.RequestError:
        raise OPAUnavailable('OPA priority service unavailable') from None
    if response.status_code >= 500:
        raise OPAUnavailable('OPA priority service unavailable')
    if response.status_code != 200:
        raise OPAInvalidDecision('Unexpected priority response')
    try:
        body = response.json()
        raw = body['result']
        priority = BusinessPriority.model_validate(raw)
        # Check exact booleans, not numeric equivalents.
        for key, value in {'simulation': True, 'human_approval_required': True,
                           'execution_allowed': False}.items():
            if raw[key] is not value:
                raise ValueError('Unsafe priority response')
        ctx, decision = payload['context'], payload['opa_decision']
        for key in ('risk_id', 'service_id', 'risk_score', 'business_criticality',
                    'rto_minutes', 'rpo_minutes'):
            if getattr(priority, key) != ctx[key]:
                raise ValueError('Priority context mismatch')
        for key in ('incident_id', 'recommended_action', 'escalation_required'):
            if getattr(priority, key) != decision[key]:
                raise ValueError('Priority decision mismatch')
    except (ValidationError, ValueError, KeyError, TypeError):
        raise OPAInvalidDecision('Invalid or inconsistent business priority') from None
    return priority


def register_business_priority(app, authorized, evaluate_risk, evaluate_soc,
                               ApiError, documented_errors):
    def priority_for(evaluation, request):
        try:
            return evaluate_priority(request.app.state.opa_client, evaluation)
        except OPAUnavailable:
            raise ApiError(503, 'SERVICE_UNAVAILABLE', 'OPA priority service unavailable') from None
        except OPAInvalidDecision:
            raise ApiError(502, 'UPSTREAM_ERROR', 'Invalid or unavailable priority decision') from None

    @app.post('/api/v1/risks/prioritize', response_model=PrioritizedRisk,
              dependencies=[Depends(authorized)],
              responses=documented_errors(400, 401, 404, 422, 500, 502, 503))
    def prioritize_risk(payload: RiskEvaluationRequest, request: Request):
        evaluation = evaluate_risk(payload, request)
        return PrioritizedRisk(**evaluation.model_dump(mode='json'),
                               business_priority=priority_for(evaluation, request))

    @app.post('/api/v1/grc/incidents/prioritize', response_model=PrioritizedIncident,
              dependencies=[Depends(authorized)],
              responses=documented_errors(400, 401, 404, 422, 500, 502, 503))
    def prioritize_soc(payload: SocEvaluationRequest, request: Request):
        evaluation = evaluate_soc(payload, request)
        return PrioritizedIncident(**evaluation.model_dump(mode='json'),
                                   business_priority=priority_for(evaluation, request))
