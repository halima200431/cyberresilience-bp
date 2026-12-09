import pytest
from pydantic import ValidationError
from api.grc_schemas import RiskContext
from grc.bia_risk_link import get_risk_context


@pytest.mark.parametrize(
    "risk_id,service_id,criticality",
    [
        ("RISK-001", "SVC-PORTAL-DEMO", 4),
        ("RISK-004", "SVC-TRANSFER-DEMO", 5),
        ("RISK-007", "SVC-REPORTING-DEMO", 2),
    ],
)
def test_valid_service_context(risk_id, service_id, criticality):
    context = RiskContext.model_validate(
        get_risk_context(risk_id)
    )

    assert context.service_id == service_id
    assert context.business_criticality == criticality
    assert context.simulation is True
    assert context.human_approval_required is True


@pytest.mark.parametrize(
    "field,value",
    [
        ("service_id", "UNKNOWN-SERVICE"),
        ("service_name", ""),
        ("business_criticality", 0),
        ("business_criticality", 6),
        ("business_criticality", "4"),
        ("risk_score", 26),
        ("risk_level", "unknown"),
        ("rto_minutes", 0),
        ("rpo_minutes", -1),
        ("simulation", False),
        ("human_approval_required", False),
        ("recovery_objectives_hypothetical", False),
    ],
)
def test_invalid_context(field, value):
    context = get_risk_context("RISK-001")
    context[field] = value

    with pytest.raises(ValidationError):
        RiskContext.model_validate(context)


def test_unknown_property():
    context = get_risk_context("RISK-001")
    context["unexpected_field"] = "test"

    with pytest.raises(ValidationError):
        RiskContext.model_validate(context)


def test_missing_service_id():
    context = get_risk_context("RISK-001")
    del context["service_id"]

    with pytest.raises(ValidationError):
        RiskContext.model_validate(context)
