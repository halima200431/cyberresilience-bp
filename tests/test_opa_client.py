import json

import httpx
import pytest

from api.schemas import CONTRACTS
from api.opa_client import (
    OPAClient,
    OPAInvalidInput,
    OPAInvalidDecision,
    OPAUnavailable,
)


@pytest.fixture
def golden():
    return json.loads(
        (CONTRACTS / "examples" / "golden-path.json")
        .read_text(encoding="utf-8-sig")
    )


def make_client(handler):
    return OPAClient(
        base_url="http://opa.test:8181",
        decision_path="/v1/data/resilix/incident/decision",
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.parametrize(
    "severity,classification,action,escalation",
    [
        ("low", "normal", "continue_monitoring", False),
        ("medium", "high", "request_analyst_review", False),
        ("high", "high", "request_analyst_review", False),
        ("critical", "critical", "request_crisis_review", True),
    ],
)
def test_valid_decision(
    golden, severity, classification, action, escalation
):
    payload = {
        **golden["opa_input"],
        "severity": severity,
    }

    expected = {
        **golden["expected_opa_decision"],
        "source_severity": severity,
        "classification": classification,
        "recommended_action": action,
        "escalation_required": escalation,
    }

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == (
            "/v1/data/resilix/incident/decision"
        )
        assert json.loads(request.content) == {
            "input": payload
        }

        return httpx.Response(
            200, json={"result": expected}
        )

    assert make_client(handler).evaluate(payload) == expected


@pytest.mark.parametrize(
    "field,value",
    [
        ("simulation", False),
        ("severity", "unknown"),
        ("risk_id", "INVALID"),
        ("service_id", "UNKNOWN"),
        ("incident_id", " "),
    ],
)
def test_invalid_input(golden, field, value):
    payload = {
        **golden["opa_input"],
        field: value,
    }

    def handler(request):
        pytest.fail("Invalid input must not reach OPA")

    with pytest.raises(OPAInvalidInput):
        make_client(handler).evaluate(payload)


@pytest.mark.parametrize(
    "field,value",
    [
        ("input_valid", False),
        ("execution_allowed", True),
        ("human_approval_required", False),
        ("simulation", False),
        ("classification", "invalid"),
        ("escalation_required", False),
        ("recommended_action", "continue_monitoring"),
        ("policy_version", "2.0.0"),
        ("incident_id", "INC-OTHER"),
        ("risk_id", "RISK-999"),
        ("service_id", "SVC-TRANSFER-DEMO"),
        ("attack_type", "Ransomware"),
    ],
)
def test_invalid_decision(golden, field, value):
    decision = {
        **golden["expected_opa_decision"],
        field: value,
    }

    def handler(request):
        return httpx.Response(
            200, json={"result": decision}
        )

    with pytest.raises(OPAInvalidDecision):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


@pytest.mark.parametrize(
    "body",
    [{}, {"result": None}, [], {"result": {}}],
)
def test_missing_or_invalid_result(golden, body):
    def handler(request):
        return httpx.Response(200, json=body)

    with pytest.raises(OPAInvalidDecision):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


def test_invalid_json(golden):
    def handler(request):
        return httpx.Response(
            200, content=b"not-json"
        )

    with pytest.raises(OPAInvalidDecision):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


@pytest.mark.parametrize("status", [500, 502, 503])
def test_opa_server_error(golden, status):
    def handler(request):
        return httpx.Response(status)

    with pytest.raises(OPAUnavailable):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


@pytest.mark.parametrize("status", [302, 400, 401, 404])
def test_unexpected_status(golden, status):
    def handler(request):
        return httpx.Response(status)

    with pytest.raises(OPAInvalidDecision):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


def test_connection_failure(golden):
    def handler(request):
        raise httpx.ConnectError(
            "Connection refused", request=request
        )

    with pytest.raises(OPAUnavailable):
        make_client(handler).evaluate(
            golden["opa_input"]
        )


def test_timeout(golden):
    def handler(request):
        raise httpx.ReadTimeout(
            "Request timed out", request=request
        )

    with pytest.raises(OPAUnavailable):
        make_client(handler).evaluate(
            golden["opa_input"]
        )