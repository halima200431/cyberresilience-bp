"""Secure OPA decision client for RESILIX AI."""

import os

import httpx
from jsonschema import ValidationError

from .schemas import validator


class OPAError(Exception):
    """Base OPA integration error."""


class OPAInvalidInput(OPAError):
    """Input does not comply with the OPA contract."""


class OPAUnavailable(OPAError):
    """OPA service is unavailable."""


class OPAInvalidDecision(OPAError):
    """OPA returned an invalid or inconsistent decision."""


class OPAClient:
    def __init__(
        self,
        base_url=None,
        decision_path=None,
        timeout=5.0,
        transport=None,
    ):
        self.base_url = (
            base_url
            or os.getenv("OPA_URL", "http://127.0.0.1:8181")
        ).rstrip("/")

        self.decision_path = decision_path or os.getenv(
            "OPA_DECISION_PATH",
            "/v1/data/resilix/incident/decision",
        )

        self.timeout = timeout
        self.transport = transport

        self.input_validator = validator("opa-input")
        self.decision_validator = validator("opa-decision")

    def evaluate(self, payload: dict) -> dict:
        # Validate the input before contacting OPA.
        try:
            self.input_validator.validate(payload)
        except ValidationError:
            raise OPAInvalidInput(
                "Invalid OPA input contract"
            ) from None

        # Request the policy decision.
        try:
            with httpx.Client(
                timeout=self.timeout,
                transport=self.transport,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = client.post(
                    self.base_url + self.decision_path,
                    json={"input": payload},
                )

        except httpx.RequestError:
            raise OPAUnavailable(
                "OPA service unavailable"
            ) from None

        if response.status_code >= 500:
            raise OPAUnavailable(
                "OPA service unavailable"
            )

        if response.status_code != 200:
            raise OPAInvalidDecision(
                "Unexpected OPA response status"
            )

        # Extract the decision safely.
        try:
            body = response.json()
        except ValueError:
            raise OPAInvalidDecision(
                "Invalid OPA JSON response"
            ) from None

        if not isinstance(body, dict):
            raise OPAInvalidDecision(
                "Invalid OPA response structure"
            )

        decision = body.get("result")

        # Validate the complete decision contract.
        try:
            self.decision_validator.validate(decision)
        except ValidationError:
            raise OPAInvalidDecision(
                "Invalid OPA decision contract"
            ) from None

        # Verify incident correlation.
        for field in (
            "incident_id",
            "risk_id",
            "service_id",
            "attack_type",
        ):
            if decision[field] != payload[field]:
                raise OPAInvalidDecision(
                    "OPA decision correlation mismatch"
                )

        if decision["source_severity"] != payload["severity"]:
            raise OPAInvalidDecision(
                "OPA severity mismatch"
            )

        # Enforce simulation and human approval.
        if (
            decision["input_valid"] is not True
            or decision["simulation"] is not True
            or decision["human_approval_required"] is not True
            or decision["execution_allowed"] is not False
        ):
            raise OPAInvalidDecision(
                "Unsafe OPA decision"
            )

        return decision