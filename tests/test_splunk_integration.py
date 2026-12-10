
"""Integration tests for FastAPI to Splunk HEC."""

import json

from unittest.mock import Mock

import joblib
import pandas as pd
import pytest

from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

import api.main as backend

from api.schemas import FEATURES, ROOT
from api.services.splunk_service import SplunkError


AUTH = {"Authorization": "Bearer integration-test-token"}


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    path = tmp_path_factory.mktemp("rf") / "model.joblib"

    x = pd.DataFrame(
        [[0] * 78, [1] * 78, [99] * 78, [100] * 78],
        columns=FEATURES
    )

    model = RandomForestClassifier(
        n_estimators=20,
        random_state=42
    )

    model.fit(x, [0, 0, 1, 1])
    joblib.dump(model, path)

    return path


@pytest.fixture
def client(tmp_path, trained_model, monkeypatch):

    monkeypatch.setenv("SIMULATION_MODE", "true")
    monkeypatch.setenv("SPLUNK_ENABLED", "true")

    catalog = tmp_path / "services.csv"

    catalog.write_text(
        "service_id\nSVC-PORTAL-DEMO\n",
        encoding="utf-8"
    )

    app = backend.create_app(
        model_path=trained_model,
        db_path=tmp_path / "test.sqlite3",
        catalog_path=catalog,
        token="integration-test-token"
    )

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def sender(monkeypatch):
    mock = Mock(return_value={"status": "accepted"})

    monkeypatch.setattr(backend, "send_alert", mock)

    return mock


@pytest.fixture
def alert():
    path = ROOT / "docs/contracts/examples/golden-path.json"

    data = json.loads(
        path.read_text(encoding="utf-8-sig")
    )["alert"]

    data["detector"] = "baseline"

    return data


def detection_payload(value):
    return {
        "schema_version": "1.0",
        "event_id": "EVT-SPLUNK-INTEGRATION",
        "service_id": "SVC-PORTAL-DEMO",
        "severity": "critical",
        "attack_type": "DDoS",
        "attack_type_source": "simulation_context",
        "timestamp": "2026-12-10T12:00:00Z",
        "simulation": True,
        "features": {
            name: value for name in FEATURES
        }
    }


def test_external_alert_forwarded(client, sender, alert):

    response = client.post(
        "/api/v1/alerts",
        json=alert,
        headers=AUTH
    )

    assert response.status_code == 201
    sender.assert_called_once_with(response.json())


def test_identical_replay_not_forwarded(client, sender, alert):

    first = client.post(
        "/api/v1/alerts", json=alert, headers=AUTH
    )

    replay = client.post(
        "/api/v1/alerts", json=alert, headers=AUTH
    )

    assert first.status_code == 201
    assert replay.status_code == 200
    assert sender.call_count == 1


def test_conflicting_alert_not_forwarded(client, sender, alert):

    first = client.post(
        "/api/v1/alerts", json=alert, headers=AUTH
    )

    conflicting = {
        **alert,
        "severity": "low"
    }

    second = client.post(
        "/api/v1/alerts",
        json=conflicting,
        headers=AUTH
    )

    assert first.status_code == 201
    assert second.status_code == 409
    assert sender.call_count == 1


@pytest.mark.parametrize(
    "value, expected_label",
    [(0, "BENIGN"), (100, "ATTACK")]
)
def test_detection_forwarding(
    client, sender, value, expected_label
):

    payload = detection_payload(value)

    response = client.post(
        "/api/v1/detections",
        json=payload,
        headers=AUTH
    )

    assert response.status_code == 201

    result = response.json()

    assert result["predicted_label"] == expected_label

    if expected_label == "ATTACK":
        sender.assert_called_once_with(result["alert"])
    else:
        sender.assert_not_called()

    replay = client.post(
        "/api/v1/detections",
        json=payload,
        headers=AUTH
    )

    assert replay.status_code == 200
    assert sender.call_count == (
        1 if expected_label == "ATTACK" else 0
    )


def test_disabled_splunk(
    client, sender, alert, monkeypatch
):

    monkeypatch.setenv("SPLUNK_ENABLED", "false")

    response = client.post(
        "/api/v1/alerts",
        json=alert,
        headers=AUTH
    )

    assert response.status_code == 201
    sender.assert_not_called()


def test_splunk_failure_preserves_alert(
    client, sender, alert, caplog
):

    sender.side_effect = SplunkError(
        "HEC communication failure"
    )

    response = client.post(
        "/api/v1/alerts",
        json=alert,
        headers=AUTH
    )

    assert response.status_code == 201

    stored = client.get(
        "/api/v1/alerts/" + alert["alert_id"],
        headers=AUTH
    )

    assert stored.status_code == 200
    assert stored.json() == response.json()

    sender.assert_called_once()

    assert "Splunk delivery not confirmed" in caplog.text


def test_rf_alert_preserved_when_splunk_unavailable(
    client, sender
):

    sender.side_effect = SplunkError("HEC timeout")

    response = client.post(
        "/api/v1/detections",
        json=detection_payload(100),
        headers=AUTH
    )

    assert response.status_code == 201

    alert = response.json()["alert"]

    stored = client.get(
        "/api/v1/alerts/" + alert["alert_id"],
        headers=AUTH
    )

    assert stored.status_code == 200
    assert stored.json() == alert


def test_unauthorized_alert_not_forwarded(
    client, sender, alert
):

    response = client.post(
        "/api/v1/alerts",
        json=alert
    )

    assert response.status_code == 401
    sender.assert_not_called()
