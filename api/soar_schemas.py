"""Existing incident and human-decision contracts; no wire-format extension."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from .schemas import NonBlank, Service, Severity, valid_timestamp


class SimulatedModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    simulation: Literal[True]

    @field_validator('simulation', mode='before')
    @classmethod
    def simulation_only(cls, value):
        if value is not True:
            raise ValueError('Simulation must be true')
        return value


class Incident(SimulatedModel):
    schema_version: Literal['1.0']
    event_id: NonBlank
    incident_id: NonBlank
    alert_id: NonBlank
    risk_id: NonBlank
    service_id: Service
    attack_type: NonBlank
    severity: Severity
    workflow_action: Literal['request_crisis_review']
    timestamp: NonBlank
    human_approval_required: Literal[True]

    @field_validator('timestamp')
    @classmethod
    def utc_timestamp(cls, value):
        return valid_timestamp(value)

    @field_validator('human_approval_required', mode='before')
    @classmethod
    def human_required(cls, value):
        if value is not True:
            raise ValueError('Human approval must be required')
        return value


class HumanDecisionRequest(SimulatedModel):
    decision: Literal['approved', 'rejected']
    reason: NonBlank
    timestamp: NonBlank

    @field_validator('timestamp')
    @classmethod
    def utc_timestamp(cls, value):
        return valid_timestamp(value)


class HumanDecision(HumanDecisionRequest):
    incident_id: NonBlank
    decider_id: NonBlank
    execution_allowed: Literal[False]

    @field_validator('execution_allowed', mode='before')
    @classmethod
    def no_execution(cls, value):
        if value is not False:
            raise ValueError('Execution must remain false')
        return value
