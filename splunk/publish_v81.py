
"""Publish V8.1 replay scores. TLS transport adapted from Sprint 2 splunk_service.py.
Independent of FastAPI; no incident creation or automatic retry.
"""

import argparse
from pathlib import Path
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import socket
import ssl
from time import perf_counter

from urllib.parse import urlsplit


class SplunkError(RuntimeError):
    """Controlled Splunk communication error."""


THRESHOLD = 0.8223336775570512
FIELDS = {"version", "scenario", "window_end", "score", "threshold", "hold_seconds",
          "mode", "raw_priority", "ai_priority", "rule", "priority", "action_mode", "replay"}


def make_envelope(record, run_id, *, test_only):
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
        raise SplunkError("Invalid run ID")
    if type(test_only) is not bool:
        raise SplunkError("Invalid test flag")
    if not isinstance(record, dict) or set(record) != {"time", "sourcetype", "event"}:
        raise SplunkError("Invalid score envelope")
    event = record["event"]
    if not isinstance(event, dict) or set(event) != FIELDS:
        raise SplunkError("Invalid score fields")
    t = record["time"]
    if (record["sourcetype"] != "resilix:v81:score" or type(t) is not int
            or not 30 <= t <= 253402300799 or t % 30
            or type(event["window_end"]) is not int or event["window_end"] != t
            or event["version"] != "8.1" or event["mode"] != "ai"
            or event["action_mode"] != "human_review" or event["replay"] is not True
            or event["threshold"] != THRESHOLD or event["hold_seconds"] != 120
            or not isinstance(event["scenario"], str) or not event["scenario"].strip()):
        raise SplunkError("Invalid frozen score contract")
    score = event["score"]
    if type(score) not in (float, int) or not math.isfinite(score) or not 0 <= score <= 1:
        raise SplunkError("Invalid score")
    for field in ("raw_priority", "ai_priority", "rule", "priority"):
        if type(event[field]) is not int or event[field] not in (0, 1):
            raise SplunkError("Invalid priority field")
    if event["priority"] != event["ai_priority"] or event["raw_priority"] != int(score > THRESHOLD):
        # Frozen decision uses > (checked against v81.py).
        raise SplunkError("Inconsistent score priority")
    key = json.dumps([run_id, event["scenario"], t, event["version"]], separators=(",", ":"))
    score_id = "v81-" + hashlib.sha256(key.encode()).hexdigest()
    enriched = dict(event, score_id=score_id, run_id=run_id, simulation=True,
                    test_only=test_only, detector="gradient_boosting", event_kind="surveillance_score")
    return dict(index=os.getenv("SPLUNK_INDEX", "resilix_alerts"), source="resilix:proactive_v81",
                sourcetype="resilix:v81:score", time=t, event=enriched)


def send_score(record: dict, run_id: str, *, test_only: bool) -> dict:
    """Publish one validated score with its original window time."""
    payload = make_envelope(record, run_id, test_only=test_only)

    result = send_envelopes([payload])
    return dict(result, score_id=payload["event"]["score_id"])


def _dial_loopback_ipv4_first(address, timeout, source_address=None):
    _, port = address
    try:
        return socket.create_connection(('127.0.0.1', port), timeout, source_address)
    except OSError:
        return socket.create_connection(('::1', port), timeout, source_address)


def send_envelopes(payloads, *, report_timing=False, prefer_ipv4_loopback=False):
    """Internal HTTPS transport: one or more prevalidated HEC envelopes."""
    started = perf_counter()
    if not payloads or len(payloads)>200:
        raise SplunkError("Invalid HEC batch size")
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

    # Serialize the alert safely.
    try:
        body = "\n".join(json.dumps(payload, ensure_ascii=False, allow_nan=False) for payload in payloads).encode("utf-8")

    except (TypeError, ValueError, UnicodeError):
        raise SplunkError(
            "Invalid score JSON payload"
        ) from None

    connection = http.client.HTTPSConnection(
        endpoint.hostname,
        port,
        timeout=timeout,
        context=context,
    )

    if prefer_ipv4_loopback and endpoint.hostname == "localhost":
        # Only override TCP dialing. The TLS context and server name stay intact.
        connection._create_connection = _dial_loopback_ipv4_first

    prepared = perf_counter()
    try:
        connection.connect()
        connected = perf_counter()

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
        verified = perf_counter()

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

        written = perf_counter()
        response = connection.getresponse()
        response_headers = perf_counter()
        raw = response.read()
        response_body = perf_counter()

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

        receipt = {
            "status": "accepted",
            "http_status": response.status,
            "hec_code": 0,
        }

        if report_timing:
            receipt["phases_ms"] = {
                "prepare_ms": (prepared - started) * 1000,
                "connect_tls_ms": (connected - prepared) * 1000,
                "peer_pin_ms": (verified - connected) * 1000,
                "request_write_ms": (written - verified) * 1000,
                "response_headers_ms": (response_headers - written) * 1000,
                "response_body_ms": (response_body - response_headers) * 1000,
                "response_validation_ms": (perf_counter() - response_body) * 1000,
            }
        return receipt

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


def publish_file(source, receipt, run_id, *, test_only):
    # Validate entire input before transmitting anything. Bound one diagnostic batch.
    records = []
    ids = set()
    with Path(source).open(encoding="utf-8-sig") as f:
        for line in f:
            if len(records) >= 1000:
                raise SplunkError("Diagnostic batch exceeds 1000 windows")
            record = json.loads(line)
            score_id = make_envelope(record, run_id, test_only=test_only)["event"]["score_id"]
            if score_id in ids:
                raise SplunkError("Duplicate score in input")
            ids.add(score_id)
            records.append(record)
    if not records:
        raise SplunkError("Empty score batch")
    # Exclusive receipt prevents accidental resend to the same local evidence file.
    with Path(receipt).open("x", encoding="utf-8") as f:
        for record in records:
            score_id = make_envelope(record, run_id, test_only=test_only)["event"]["score_id"]
            # Persist intent before the request: a crash leaves ambiguous delivery visible.
            f.write(json.dumps(dict(score_id=score_id, status="pending")) + "\n")
            f.flush()
            try:
                result = send_score(record, run_id, test_only=test_only)
            except SplunkError as exc:
                f.write(json.dumps(dict(score_id=score_id, status="unconfirmed", error=str(exc))) + "\n")
                f.flush()
                raise
            f.write(json.dumps(result) + "\n")
            f.flush()
    return len(records)


def main():
    from dotenv import load_dotenv
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--receipt", required=True, type=Path)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--test-only", action="store_true", required=True)
    args = ap.parse_args()
    load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=True)
    if os.getenv("SPLUNK_ENABLED", "").lower() != "true":
        raise SystemExit("Splunk disabled")
    try:
        count = publish_file(args.input, args.receipt, args.run_id, test_only=args.test_only)
    except (SplunkError, OSError, ValueError) as exc:
        # No raw HTTP response or configuration is printed.
        raise SystemExit(str(exc) if isinstance(exc, SplunkError) else type(exc).__name__) from None
    print(f"HEC ACCEPTED: {count}; RUN ID: {args.run_id}")
    print("Indexation must be confirmed in Splunk; no automatic retry.")


if __name__ == "__main__":
    main()
