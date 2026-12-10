
"""Secure Splunk HEC connector for RESILIX AI."""

import hashlib
import hmac
import http.client
import json
import math
import os
import re
import ssl

from urllib.parse import urlsplit


class SplunkError(RuntimeError):
    """Controlled Splunk communication error."""


def send_alert(alert: dict) -> dict:
    """Send a validated RESILIX alert to Splunk HEC."""

    url = os.getenv("SPLUNK_HEC_URL", "").strip()
    token = os.getenv("SPLUNK_HEC_TOKEN", "").strip()
    fingerprint = os.getenv(
        "SPLUNK_HEC_CERT_SHA256", ""
    ).strip().lower()
    ca_bundle = os.getenv("SPLUNK_CA_BUNDLE", "").strip()

    if not url or not token:
        raise SplunkError("Missing HEC configuration")

    # Validate the HEC endpoint.
    try:
        endpoint = urlsplit(url)
    except ValueError:
        raise SplunkError(
            "Invalid HTTPS HEC endpoint"
        ) from None

    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.username is not None
        or endpoint.password is not None
        or endpoint.query
        or endpoint.fragment
        or endpoint.path != "/services/collector/event"
    ):
        raise SplunkError("Invalid HTTPS HEC endpoint")

    # Validate the timeout and port.
    try:
        timeout = float(
            os.getenv("SPLUNK_TIMEOUT_SECONDS", "5")
        )

        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError

        port = (
            endpoint.port
            if endpoint.port is not None
            else 443
        )

        if not 1 <= port <= 65535:
            raise ValueError

    except ValueError:
        raise SplunkError(
            "Invalid HEC configuration"
        ) from None

    # Validate the alert payload.
    if not isinstance(alert, dict):
        raise SplunkError("Invalid alert payload")

    if alert.get("simulation") is not True:
        raise SplunkError(
            "Only simulation alerts are supported"
        )

    # Validate alert and correlation identifiers.
    for field in ("alert_id", "event_id"):
        value = alert.get(field)

        if not isinstance(value, str) or not value.strip():
            raise SplunkError(
                f"Missing or invalid {field}"
            )

    # Configure TLS verification.
    if fingerprint:

        # Explicit certificate pinning for the local lab only.
        if endpoint.hostname not in (
            "localhost",
            "127.0.0.1",
        ):
            raise SplunkError(
                "Certificate pinning is local-only"
            )

        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise SplunkError(
                "Invalid certificate fingerprint"
            )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    else:

        # Standard certificate and hostname verification.
        try:
            context = ssl.create_default_context(
                cafile=ca_bundle or None
            )
        except (OSError, ValueError):
            raise SplunkError(
                "Invalid HEC CA configuration"
            ) from None

    # Build the Splunk HEC envelope.
    payload = {
        "index": os.getenv(
            "SPLUNK_INDEX", "resilix_alerts"
        ),
        "source": "resilix:fastapi",
        "sourcetype": os.getenv(
            "SPLUNK_SOURCETYPE", "resilix:alert"
        ),
        "event": alert,
    }

    # Serialize the alert safely.
    try:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

    except (TypeError, ValueError, UnicodeError):
        raise SplunkError(
            "Invalid alert JSON payload"
        ) from None

    connection = http.client.HTTPSConnection(
        endpoint.hostname,
        port,
        timeout=timeout,
        context=context,
    )

    try:
        connection.connect()

        # Verify the pinned certificate before sending credentials.
        if fingerprint:
            certificate = connection.sock.getpeercert(
                binary_form=True
            )

            actual = hashlib.sha256(
                certificate
            ).hexdigest()

            if not hmac.compare_digest(
                fingerprint, actual
            ):
                raise SplunkError(
                    "HEC certificate fingerprint mismatch"
                )

        # Prevent automatic reconnection after certificate checking.
        connection.auto_open = 0

        # Send the event.
        connection.request(
            "POST",
            endpoint.path,
            body=body,
            headers={
                "Authorization": "Splunk " + token,
                "Content-Type": "application/json",
            },
        )

        response = connection.getresponse()
        raw = response.read()

        # Handle authentication errors.
        if response.status in (401, 403):
            raise SplunkError(
                "HEC authentication rejected"
            )

        # Handle other HTTP errors.
        if response.status != 200:
            raise SplunkError(
                f"HEC HTTP error: {response.status}"
            )

        # Validate the HEC response.
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeError):
            raise SplunkError(
                "Invalid HEC JSON response"
            ) from None

        if (
            not isinstance(result, dict)
            or type(result.get("code")) is not int
            or result["code"] != 0
        ):
            raise SplunkError(
                "HEC rejected the event"
            )

        return {
            "status": "accepted",
            "http_status": response.status,
            "hec_code": 0,
            "alert_id": alert["alert_id"],
        }

    except TimeoutError:
        raise SplunkError(
            "HEC timeout: delivery not confirmed"
        ) from None

    except ssl.SSLError:
        raise SplunkError(
            "HEC TLS failure"
        ) from None

    except (OSError, http.client.HTTPException):
        raise SplunkError(
            "HEC communication failure"
        ) from None

    finally:
        connection.close()
