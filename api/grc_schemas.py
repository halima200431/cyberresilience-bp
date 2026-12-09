"""Response schema for simulated GRC/BIA risk context."""

from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field
from .schemas import NonBlank, Service


class RiskContext(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    risk_id: NonBlank
    risk_name: NonBlank
    service_id: Service
    service_name: NonBlank
    asset_id: NonBlank
    attack_type: NonBlank

    risk_score: Annotated[int, Field(ge=1, le=25)]
    risk_level: Literal["low", "moderate", "high", "critical"]

    business_criticality: Annotated[int, Field(ge=1, le=5)]
    rto_minutes: Annotated[int, Field(ge=1)]
    rpo_minutes: Annotated[int, Field(ge=0)]

    workaround: NonBlank
    recovery_objectives_hypothetical: Literal[True]
    human_approval_required: Literal[True]
    simulation: Literal[True]
