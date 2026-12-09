import joblib
import pandas as pd
import pytest

from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.main import create_app
from api.schemas import FEATURES, validator
from api.grc_schemas import RiskContext
from grc.bia_risk_link import IntegrationError


TOKEN = "test-only-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
BASE_URL = "/api/v1/grc/risks"


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    path = tmp_path_factory.mktemp("grc_rf") / "model.joblib"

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


@pytest.mark.parametrize(
    "risk_id,service_id,criticality,rto,rpo",
    [
        ("RISK-001", "SVC-PORTAL-DEMO", 4, 240, 60),
        ("RISK-004", "SVC-TRANSFER-DEMO", 5, 60, 15),
        ("RISK-007", "SVC-REPORTING-DEMO", 2, 1440, 480),
    ],
)
def test_valid_context(
    client, risk_id, service_id, criticality, rto, rpo
):
    response = client.get(
        f"{BASE_URL}/{risk_id}/context",
        headers=AUTH,
    )

    assert response.status_code == 200

    context = RiskContext.model_validate(response.json())

    assert context.risk_id == risk_id
    assert context.service_id == service_id
    assert context.business_criticality == criticality
    assert context.rto_minutes == rto
    assert context.rpo_minutes == rpo
    assert context.simulation is True
    assert context.human_approval_required is True


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong-token"}],
)
def test_unauthorized(client, headers):
    response = client.get(
        f"{BASE_URL}/RISK-001/context",
        headers=headers,
    )

    assert response.status_code == 401
    validator("error").validate(response.json())


def test_unknown_risk(client):
    response = client.get(
        f"{BASE_URL}/RISK-UNKNOWN/context",
        headers=AUTH,
    )

    assert response.status_code == 404
    validator("error").validate(response.json())


def test_grc_unavailable(client, monkeypatch):
    def unavailable(risk_id):
        raise IntegrationError("Simulated register failure")

    monkeypatch.setattr(
        "api.main.get_risk_context",
        unavailable,
    )

    response = client.get(
        f"{BASE_URL}/RISK-001/context",
        headers=AUTH,
    )

    assert response.status_code == 503
    validator("error").validate(response.json())
