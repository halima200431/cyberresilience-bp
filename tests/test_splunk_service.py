
"""Unit tests for the RESILIX AI Splunk HEC connector."""

import hashlib
import json
import ssl

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from api.services import splunk_service as service


@pytest.fixture
def alert():
    path = (
        Path(__file__).resolve().parents[1]
        / "docs/contracts/examples/golden-path.json"
    )

    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )["alert"]


@pytest.fixture
def hec(monkeypatch):
    certificate = b"test-splunk-certificate"

    fingerprint = hashlib.sha256(
        certificate
    ).hexdigest()

    settings = {
        "SPLUNK_HEC_URL":
            "https://localhost:8088/services/collector/event",
        "SPLUNK_HEC_TOKEN": "fake-token-for-unit-tests",
        "SPLUNK_HEC_CERT_SHA256": fingerprint,
        "SPLUNK_CA_BUNDLE": "",
        "SPLUNK_INDEX": "resilix_alerts",
        "SPLUNK_SOURCETYPE": "resilix:alert",
        "SPLUNK_TIMEOUT_SECONDS": "5",
    }

    for key, value in settings.items():
        monkeypatch.setenv(key, value)

    connection = MagicMock()

    connection.sock.getpeercert.return_value = certificate

    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"text":"Success","code":0}'

    constructor = MagicMock(return_value=connection)

    monkeypatch.setattr(
        service.http.client,
        "HTTPSConnection",
        constructor
    )

    return connection, response, constructor


def test_send_alert_success(alert, hec):
    connection, response, constructor = hec

    result = service.send_alert(alert)

    assert result["status"] == "accepted"
    assert result["http_status"] == 200
    assert result["hec_code"] == 0
    assert result["alert_id"] == alert["alert_id"]

    connection.request.assert_called_once()

    args = connection.request.call_args.args
    kwargs = connection.request.call_args.kwargs

    assert args[0] == "POST"
    assert args[1] == "/services/collector/event"

    payload = json.loads(kwargs["body"])

    assert payload["index"] == "resilix_alerts"
    assert payload["source"] == "resilix:fastapi"
    assert payload["sourcetype"] == "resilix:alert"
    assert payload["event"] == alert

    assert kwargs["headers"]["Authorization"] == (
        "Splunk fake-token-for-unit-tests"
    )

    connection.close.assert_called_once()


@pytest.mark.parametrize("status", [401, 403, 503])
def test_http_errors(alert, hec, status):
    connection, response, constructor = hec

    response.status = status

    with pytest.raises(service.SplunkError) as error:
        service.send_alert(alert)

    assert "fake-token-for-unit-tests" not in str(error.value)

    connection.close.assert_called_once()


@pytest.mark.parametrize(
    "body",
    [
        b"invalid-json",
        b'{"code":4}',
        b'{"text":"Missing code"}',
        b"[]",
    ]
)
def test_invalid_hec_response(alert, hec, body):
    connection, response, constructor = hec

    response.read.return_value = body

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    connection.close.assert_called_once()


def test_timeout(alert, hec):
    connection, response, constructor = hec

    connection.getresponse.side_effect = TimeoutError()

    with pytest.raises(service.SplunkError, match="timeout"):
        service.send_alert(alert)

    # No automatic retry after an uncertain delivery.
    connection.request.assert_called_once()
    connection.close.assert_called_once()


def test_connection_failure(alert, hec):
    connection, response, constructor = hec

    connection.connect.side_effect = ConnectionRefusedError()

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    connection.request.assert_not_called()
    connection.close.assert_called_once()


def test_tls_failure(alert, hec):
    connection, response, constructor = hec

    connection.connect.side_effect = ssl.SSLError(
        "TLS handshake failed"
    )

    with pytest.raises(service.SplunkError, match="TLS"):
        service.send_alert(alert)

    connection.request.assert_not_called()


def test_certificate_mismatch(alert, hec):
    connection, response, constructor = hec

    connection.sock.getpeercert.return_value = (
        b"unexpected-certificate"
    )

    with pytest.raises(
        service.SplunkError,
        match="fingerprint mismatch"
    ):
        service.send_alert(alert)

    # Never send the HEC token to an untrusted certificate.
    connection.request.assert_not_called()
    connection.close.assert_called_once()


@pytest.mark.parametrize(
    "variable",
    ["SPLUNK_HEC_TOKEN", "SPLUNK_HEC_URL"]
)
def test_missing_configuration(
    alert, hec, monkeypatch, variable
):
    connection, response, constructor = hec

    monkeypatch.delenv(variable, raising=False)

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    constructor.assert_not_called()


def test_non_simulation_rejected(alert, hec):
    connection, response, constructor = hec

    alert["simulation"] = False

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    constructor.assert_not_called()


@pytest.mark.parametrize("timeout", ["0", "-5", "nan"])
def test_invalid_timeout(
    alert, hec, monkeypatch, timeout
):
    connection, response, constructor = hec

    monkeypatch.setenv(
        "SPLUNK_TIMEOUT_SECONDS", timeout
    )

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    constructor.assert_not_called()



@pytest.mark.parametrize(
    "url",
    [
        "https://[invalid",
        "http://localhost:8088/services/collector/event",
    ]
)
def test_invalid_url(alert, hec, monkeypatch, url):
    connection, response, constructor = hec

    monkeypatch.setenv("SPLUNK_HEC_URL", url)

    with pytest.raises(service.SplunkError):
        service.send_alert(alert)

    constructor.assert_not_called()


@pytest.mark.parametrize("field", ["alert_id", "event_id"])
def test_missing_identifier(alert, hec, field):
    connection, response, constructor = hec

    alert.pop(field)

    with pytest.raises(service.SplunkError, match=field):
        service.send_alert(alert)

    constructor.assert_not_called()


def test_invalid_ca_bundle(alert, hec, monkeypatch, tmp_path):
    connection, response, constructor = hec

    monkeypatch.delenv(
        "SPLUNK_HEC_CERT_SHA256",
        raising=False
    )

    monkeypatch.setenv(
        "SPLUNK_CA_BUNDLE",
        str(tmp_path / "missing-ca.pem")
    )

    with pytest.raises(service.SplunkError, match="CA"):
        service.send_alert(alert)

    constructor.assert_not_called()


def test_invalid_json_payload(alert, hec):
    connection, response, constructor = hec

    alert["attack_score"] = float("nan")

    with pytest.raises(
        service.SplunkError,
        match="JSON payload"
    ):
        service.send_alert(alert)

    constructor.assert_not_called()
