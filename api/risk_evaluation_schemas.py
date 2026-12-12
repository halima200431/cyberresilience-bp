"""RESILIXAI-109: typed contract for the read-only risk evaluation endpoint."""
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator
from .schemas import NonBlank, Service, Severity
from .grc_schemas import RiskContext


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


RiskId = Annotated[str, Field(pattern=r'^RISK-[0-9]{3}$')]
Rating = Annotated[int, Field(ge=1, le=5)]
RiskScore = Annotated[int, Field(ge=1, le=25)]


class RiskEvaluationRequest(StrictModel):
    incident_id: NonBlank
    risk_id: RiskId | None = None
    service_id: Service
    attack_type: NonBlank
    severity: Severity
    simulation: Literal[True]

    @field_validator('simulation', mode='before')
    @classmethod
    def simulated_only(cls, value):
        if value is not True:
            raise ValueError('Simulation must be true')
        return value


class RiskAssessment(StrictModel):
    probability: Rating
    impact: Rating
    risk_score: RiskScore
    risk_level: Literal['low', 'medium', 'high', 'critical']
    assessment_basis: Literal['inherent']
    probability_rationale: NonBlank
    impact_rationale: NonBlank
    security_controls: NonBlank
    risk_owner: NonBlank
    treatment_strategy: Literal['mitigate', 'avoid', 'transfer', 'accept']
    status: Literal['open', 'in_treatment', 'closed']


class PolicyDecision(StrictModel):
    policy_version: Literal['1.0.0']
    incident_id: NonBlank
    risk_id: RiskId
    service_id: Service
    attack_type: NonBlank
    source_severity: Severity
    input_valid: Literal[True]
    classification: Literal['normal', 'high', 'critical']
    escalation_required: bool
    recommended_action: Literal['continue_monitoring', 'request_analyst_review', 'request_crisis_review']
    reason: NonBlank
    simulation: Literal[True]
    human_approval_required: Literal[True]
    execution_allowed: Literal[False]


class RiskEvaluationResponse(StrictModel):
    schema_version: Literal['1.0'] = '1.0'
    context: RiskContext
    assessment: RiskAssessment
    opa_decision: PolicyDecision
