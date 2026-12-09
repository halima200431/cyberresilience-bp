import joblib
import pandas as pd
import pytest

from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.main import create_app
from api.schemas import FEATURES, validator
from api.opa_client import (
    OPAClient,
    OPAUnavailable,
    OPAInvalidDecision,
)
from grc.bia_risk_link import IntegrationError


TOKEN = "test-only-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
URL = "/api/v1/policies/evaluate"


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    path = tmp_path_factory.mktemp("opa_rf") / "model.joblib"

    features = pd.DataFrame(
        [[0] * 78, [1] * 78, [99] * 78, [100] * 78],
        columns=FEATURES,
    )

    model = RandomForestClassifier(
        n_estimators=20,
        random_state=42,
    ).fit(features, [0, 0, 1, 1])

    joblib.dump(model, path)
    return path


@pytest.fixture
def client(tmp_path, trained_model, monkeypatch):
    monkeypatch.setenv("SIMULATION_MODE", "true")

    app = create_app(
        model_path=trained_model,
        db_path=tmp_path / "test.sqlite3",
        token=TOKEN,
    )

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def payload():
    return {
        "incident_id": "INC-119-TEST",
        "risk_id": "RISK-001",
        "service_id": "SVC-PORTAL-DEMO",
        "attack_type": "DDoS",
        "severity": "critical",
        "simulation": True,
    }


@pytest.fixture
def mock_opa(monkeypatch):
    def evaluate(self, data):
        rules = {
            "low": (
                "normal", False, "continue_monitoring"
            ),
            "medium": (
                "high", False, "request_analyst_review"
            ),
            "high": (
                "high", False, "request_analyst_review"
            ),
            "critical": (
                "critical", True, "request_crisis_review"
            ),
        }

        classification, escalation, action = rules[
            data["severity"]
        ]

        decision = {
            "policy_version": "1.0.0",
            "incident_id": data["incident_id"],
            "risk_id": data["risk_id"],
            "service_id": data["service_id"],
            "attack_type": data["attack_type"],
            "source_severity": data["severity"],
            "input_valid": True,
            "classification": classification,
            "escalation_required": escalation,
            "recommended_action": action,
            "reason": "Simulated OPA decision for API test",
            "simulation": True,
            "human_approval_required": True,
            "execution_allowed": False,
        }

        validator("opa-decision").validate(decision)
        return decision

    monkeypatch.setattr(OPAClient, "evaluate", evaluate)


@pytest.mark.parametrize(
    "severity,classification,escalation,action",
    [
        ("low", "normal", False, "continue_monitoring"),
        ("medium", "high", False, "request_analyst_review"),
        ("high", "high", False, "request_analyst_review"),
        ("critical", "critical", True, "request_crisis_review"),
    ],
)
def test_valid_decision(
    client, payload, mock_opa,
    severity, classification, escalation, action
):
    payload["severity"] = severity

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 200

    decision = response.json()
    validator("opa-decision").validate(decision)

    assert decision["classification"] == classification
    assert decision["escalation_required"] is escalation
    assert decision["recommended_action"] == action
    assert decision["simulation"] is True
    assert decision["human_approval_required"] is True
    assert decision["execution_allowed"] is False


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong-token"}],
)
def test_unauthorized(client, payload, headers):
    response = client.post(
        URL, json=payload, headers=headers
    )

    assert response.status_code == 401
    validator("error").validate(response.json())


@pytest.mark.parametrize(
    "field,value",
    [
        ("simulation", False),
        ("severity", "unknown"),
        ("incident_id", ""),
        ("risk_id", "INVALID"),
        ("service_id", "UNKNOWN"),
    ],
)
def test_invalid_payload(client, payload, field, value):
    payload[field] = value

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 422
    validator("error").validate(response.json())


def test_unknown_risk(client, payload):
    payload["risk_id"] = "RISK-999"

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 404
    validator("error").validate(response.json())


def test_service_mismatch(client, payload):
    payload["service_id"] = "SVC-TRANSFER-DEMO"

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 422
    validator("error").validate(response.json())


def test_attack_mismatch(client, payload):
    payload["attack_type"] = "Ransomware"

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 422
    validator("error").validate(response.json())


def test_grc_unavailable(client, payload, monkeypatch):
    def unavailable(risk_id):
        raise IntegrationError("Simulated GRC failure")

    monkeypatch.setattr(
        "api.main.get_risk_context", unavailable
    )

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 503
    validator("error").validate(response.json())


def test_opa_unavailable(client, payload, monkeypatch):
    def unavailable(self, data):
        raise OPAUnavailable("Simulated OPA failure")

    monkeypatch.setattr(
        OPAClient, "evaluate", unavailable
    )

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 503
    validator("error").validate(response.json())

    assert (
        response.json()["error"]["code"]
        == "SERVICE_UNAVAILABLE"
    )


def test_invalid_opa_decision(client, payload, monkeypatch):
    def invalid(self, data):
        raise OPAInvalidDecision("Simulated invalid decision")

    monkeypatch.setattr(
        OPAClient, "evaluate", invalid
    )

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 502
    validator("error").validate(response.json())

    assert (
        response.json()["error"]["code"]
        == "UPSTREAM_ERROR"
    )
def test_malformed_json(client):
    response = client.post(
        URL,
        content='{"incident_id":',
        headers={
            **AUTH,
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 400
    validator("error").validate(response.json())

    assert response.json()["error"]["code"] == "BAD_REQUEST"


def test_missing_required_field(client, payload):
    del payload["incident_id"]

    response = client.post(
        URL, json=payload, headers=AUTH
    )

    assert response.status_code == 422
    validator("error").validate(response.json())