"""Read-only OPA authorization for isolated Studio incidents."""

import json
import os
import subprocess
import logging

logger = logging.getLogger(__name__)


def isolated_incident_allowed(evaluation):
    """Fail closed. Eligibility only, never execution."""

    if os.getenv("SIMULATION_MODE", "").lower() != "true":
        return False

    if os.getenv("RESILIX_ISOLATED_INCIDENTS", "").lower() != "true":
        return False

    try:
        payload = {
            key: evaluation[key]
            for key in ("context", "assessment", "opa_decision")
        }

        result = subprocess.run(
            [
                "docker", "exec", "-i", "resilix-opa",
                "opa", "eval", "--format=raw",
                "--data", "/policies/business_priority.rego",
                "--data", "/policies/isolated_incident.rego",
                "--stdin-input",
                "data.resilix.isolated_incident.decision",
            ],
            input=json.dumps(
                payload, allow_nan=False
            ).encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=5.0,
        )

        decision = json.loads(result.stdout)

        if not isinstance(decision, dict):
            return False

        return (
            decision.get("policy_version") == "1.0.0"
            and decision.get("scope") == "ISOLATED_SIMULATION_ONLY"
            and decision.get("eligible_for_human_approval") is True
            and decision.get("human_approval_required") is True
            and decision.get("execution_allowed") is False
        )

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        TypeError,
    ):
        logger.warning("Isolated incident policy unavailable or invalid")
        return False