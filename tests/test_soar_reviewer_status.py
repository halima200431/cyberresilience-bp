"""Tests for individual reviewer authentication and workflow status."""

import json
import pytest

from api.reviewer_auth import ReviewerAuth, hash_password, verify_password
from api.soar_repository import utc_now
from test_soar_backend import backend, dispatch, create, AUTH, URL, GOLDEN


@pytest.fixture
def reviewer_file(tmp_path):
    password = "Synthetic-test-password-2026"
    password_hash = hash_password(password)

    accounts = {
        "test_reviewer": {
            "password_hash": password_hash,
            "decider_id": "TEST-REVIEWER-001",
            "role": "crisis_reviewer",
            "enabled": True,
        },
        "disabled_reviewer": {
            "password_hash": password_hash,
            "decider_id": "TEST-REVIEWER-002",
            "role": "crisis_reviewer",
            "enabled": False,
        },
        "test_analyst": {
            "password_hash": password_hash,
            "decider_id": "TEST-ANALYST-001",
            "role": "analyst",
            "enabled": True,
        },
    }

    path = tmp_path / "reviewers.json"
    path.write_text(json.dumps(accounts), encoding="utf-8")

    return path, password


def test_password_hash():
    password = "Synthetic-password-2026"
    first = hash_password(password)
    second = hash_password(password)

    assert first != second
    assert password not in first
    assert verify_password(password, first)
    assert not verify_password("incorrect", first)


def test_reviewer_authentication(reviewer_file):
    path, password = reviewer_file
    auth = ReviewerAuth(path)

    assert auth.authenticate(
        "test_reviewer", password
    ) == "TEST-REVIEWER-001"

    assert auth.authenticate(
        "test_reviewer", "incorrect"
    ) is None

    assert auth.authenticate(
        "unknown", password
    ) is None

    assert auth.authenticate(
        "disabled_reviewer", password
    ) is None

    assert auth.authenticate(
        "test_analyst", password
    ) is None


def status_payload(status="awaiting_approval", error_code=None):
    return {
        "status_event_id": "STATUS-TEST-" + status,
        "incident_id": GOLDEN["incident"]["incident_id"],
        "event_id": GOLDEN["incident"]["event_id"],
        "status": status,
        "timestamp": utc_now(),
        "error_code": error_code,
        "simulation": True,
    }


def test_status_persistence_and_replay(backend):
    client, _, _ = backend
    dispatch(client)

    assert create(client).status_code == 201

    path = URL + "/INC-001/status"
    payload = status_payload()

    first = client.post(path, json=payload, headers=AUTH)
    assert first.status_code == 201

    replay = client.post(path, json=payload, headers=AUTH)
    assert replay.status_code == 200
    assert replay.json() == first.json()

    result = client.get(path, headers=AUTH)
    assert result.status_code == 200
    assert result.json()["workflow_status"] == "awaiting_approval"
    assert result.json()["execution_allowed"] is False
    assert result.json()["decision"] is None


def test_status_requires_authentication(backend):
    client, _, _ = backend
    path = URL + "/INC-001/status"

    assert client.get(path).status_code == 401
    assert client.post(
        path, json=status_payload()
    ).status_code == 401


def test_early_expiration_is_refused(backend):
    client, _, _ = backend
    dispatch(client)

    assert create(client).status_code == 201

    response = client.post(
        URL + "/INC-001/status",
        json=status_payload("expired", "APPROVAL_EXPIRED"),
        headers=AUTH,
    )

    assert response.status_code == 409


def test_workflow_error_is_persisted(backend):
    client, _, _ = backend
    dispatch(client)

    assert create(client).status_code == 201

    path = URL + "/INC-001/status"

    response = client.post(
        path,
        json=status_payload("blocked", "WORKFLOW_ERROR"),
        headers=AUTH,
    )

    assert response.status_code == 201

    state = client.get(path, headers=AUTH).json()

    assert state["workflow_status"] == "blocked"
    assert state["error_code"] == "WORKFLOW_ERROR"
    assert state["execution_allowed"] is False


def test_status_event_conflict(backend):
    client, _, _ = backend
    dispatch(client)

    assert create(client).status_code == 201

    path = URL + "/INC-001/status"
    payload = status_payload()

    assert client.post(
        path, json=payload, headers=AUTH
    ).status_code == 201

    modified = {
        **payload,
        "timestamp": "2026-01-01T00:00:00Z",
    }

    assert client.post(
        path, json=modified, headers=AUTH
    ).status_code == 409

from test_soc_grc_integration import model

from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient
from api.main import create_app


@pytest.mark.parametrize("decision", ["approved", "rejected"])
def test_authenticated_human_decision(backend, reviewer_file, decision):
    client, opts, _ = backend
    path, password = reviewer_file

    dispatch(client)
    assert create(client).status_code == 201

    with TestClient(
        create_app(**opts),
        client=("127.0.0.1", 50000),
    ) as reviewer:
        reviewer.app.state.reviewer_auth = ReviewerAuth(path)

        url = URL + "/INC-001/decision"

        body = {
            "decision": decision,
            "reason": "Synthetic continuity review",
            "timestamp": "2026-01-01T00:00:00Z",
            "simulation": True,
        }

        response = reviewer.post(
            url,
            json=body,
            auth=("test_reviewer", password),
        )

        assert response.status_code == 201, response.text

        result = response.json()

        assert result["decider_id"] == "TEST-REVIEWER-001"
        assert result["decision"] == decision
        assert result["timestamp"] != body["timestamp"]
        assert result["execution_allowed"] is False
        assert result["simulation"] is True

        replay = reviewer.post(
            url,
            json=body,
            auth=("test_reviewer", password),
        )

        assert replay.status_code == 200
        assert replay.json() == result

        state = reviewer.get(
            URL + "/INC-001/status",
            headers=AUTH,
        ).json()

        assert state["decision"] == result
        assert state["workflow_status"] == (
            "approved_simulation"
            if decision == "approved"
            else "rejected_by_human"
        )


def test_effective_expiration(backend):
    client, _, _ = backend
    dispatch(client)

    assert create(client).status_code == 201

    past = (
        datetime.now(timezone.utc) - timedelta(minutes=6)
    ).isoformat().replace("+00:00", "Z")

    # Simulate elapsed time in the temporary test database.
    with client.app.state.database.connection(write=True) as conn:
        conn.execute(
            "UPDATE soar_incidents SET dispatch_completed_at=? WHERE incident_id=?",
            (past, "INC-001"),
        )

    url = URL + "/INC-001/status"

    response = client.post(
        url,
        json=status_payload("expired", "APPROVAL_EXPIRED"),
        headers=AUTH,
    )

    assert response.status_code == 201, response.text

    state = client.get(url, headers=AUTH).json()

    assert state["workflow_status"] == "expired"
    assert state["error_code"] == "APPROVAL_EXPIRED"
    assert state["decision"] is None
    assert state["execution_allowed"] is False
