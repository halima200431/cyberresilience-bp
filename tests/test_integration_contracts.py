import copy
import json
from pathlib import Path
import shutil
import subprocess

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "docs" / "contracts"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


@pytest.fixture
def golden():
    return load(CONTRACTS / "examples" / "golden-path.json")


def validate(name, data):
    schema = load(CONTRACTS / (name + ".schema.json"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)


@pytest.mark.parametrize("name", ["alert", "incident", "opa-input", "opa-decision", "error"])
def test_schema_is_valid(name):
    Draft202012Validator.check_schema(load(CONTRACTS / (name + ".schema.json")))


@pytest.mark.parametrize("name,key", [("alert", "alert"), ("incident", "incident"), ("opa-input", "opa_input"), ("opa-decision", "expected_opa_decision")])
def test_common_payload(name, key, golden):
    validate(name, golden[key])


def test_existing_incident_unchanged(golden):
    assert golden["incident"] == load(CONTRACTS / "examples" / "incident-ddos.json")


@pytest.mark.parametrize("field", ["schema_version", "event_id", "alert_id", "detector", "model_version", "predicted_label", "attack_score", "severity", "service_id", "attack_type", "attack_type_source", "timestamp", "simulation"])
def test_missing_alert_field(field, golden):
    payload = copy.deepcopy(golden["alert"])
    del payload[field]
    with pytest.raises(ValidationError):
        validate("alert", payload)


@pytest.mark.parametrize("field,value", [("schema_version", "1.0.0"), ("event_id", " "), ("attack_score", -0.01), ("attack_score", 1.01), ("attack_score", "0.98"), ("predicted_label", "BENIGN"), ("severity", "normal"), ("service_id", "UNKNOWN"), ("timestamp", "2026-02-30T10:30:00Z"), ("timestamp", "2026-12-03T10:30:00+01:00"), ("simulation", False), ("simulation", "true"), ("attack_type_source", "random_forest")])
def test_invalid_alert(field, value, golden):
    payload = {**golden["alert"], field: value}
    with pytest.raises(ValidationError):
        validate("alert", payload)


def test_unknown_attack_type(golden):
    payload = {**golden["alert"], "attack_type_source": "unknown"}
    with pytest.raises(ValidationError):
        validate("alert", payload)
    validate("alert", {**payload, "attack_type": "UNKNOWN"})


def test_extra_alert_property(golden):
    with pytest.raises(ValidationError):
        validate("alert", {**golden["alert"], "unexpected": True})


def test_common_correlation(golden):
    alert, incident, opa_input, decision, ack = (golden[k] for k in ("alert", "incident", "opa_input", "expected_opa_decision", "expected_n8n_ack"))
    for key in ("event_id", "alert_id", "service_id", "attack_type", "severity", "timestamp", "simulation", "schema_version"):
        assert alert[key] == incident[key]
    assert opa_input == {k: incident[k] for k in opa_input}
    for key in ("incident_id", "risk_id", "service_id", "attack_type"):
        assert decision[key] == incident[key]
    assert decision["source_severity"] == incident["severity"]
    assert decision["recommended_action"] == incident["workflow_action"]
    assert decision["escalation_required"] is True
    assert decision["execution_allowed"] is False
    assert decision["human_approval_required"] is True
    assert ack == {"event_id": incident["event_id"], "incident_id": incident["incident_id"], "status": "accepted", "simulation": True}


@pytest.mark.parametrize("field,value", [("execution_allowed", True), ("human_approval_required", False), ("simulation", False), ("input_valid", False), ("classification", "invalid"), ("escalation_required", False), ("recommended_action", "continue_monitoring"), ("source_severity", "low")])
def test_unsafe_or_inconsistent_opa_decision(field, value, golden):
    with pytest.raises(ValidationError):
        validate("opa-decision", {**golden["expected_opa_decision"], field: value})


@pytest.mark.parametrize("severity,classification,action", [("low", "normal", "continue_monitoring"), ("medium", "high", "request_analyst_review"), ("high", "high", "request_analyst_review"), ("critical", "critical", "request_crisis_review")])
def test_expected_policy_mapping(severity, classification, action, golden):
    payload = {**golden["expected_opa_decision"], "source_severity": severity, "classification": classification, "recommended_action": action, "escalation_required": classification == "critical"}
    validate("opa-decision", payload)


def test_invalid_opa_input(golden):
    with pytest.raises(ValidationError):
        validate("opa-input", {**golden["opa_input"], "risk_id": "RISK-ABC"})


def test_error_contract():
    validate("error", {"error": {"code": "VALIDATION_ERROR", "message": "Invalid alert", "details": [{"field": "attack_score", "reason": "Out of range"}]}})


def test_openapi_references_and_routes(golden):
    api = load(CONTRACTS / "openapi.json")
    assert api["openapi"] == "3.1.0"
    assert api["security"] == [{"BearerAuth": []}]
    assert api["paths"]["/health"]["get"]["security"] == []
    webhook = api["paths"]["/webhook/resilix-incident"]["post"]
    assert webhook["security"] == [{"WebhookToken": []}]
    assert webhook["requestBody"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/Incident"
    schemas = api["components"]["schemas"]
    Draft202012Validator(schemas["WebhookAck"]).validate(golden["expected_n8n_ack"])
    assert schemas["HumanDecision"]["properties"]["execution_allowed"]["const"] is False
    assert "decider_id" not in schemas["HumanDecisionRequest"]["properties"]
    for schema in schemas.values():
        if "$ref" in schema:
            assert (CONTRACTS / schema["$ref"]).is_file()
    # Check internal references throughout the document (not a full OpenAPI validator).
    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node and node["$ref"].startswith("#/"):
                target = api
                for key in node["$ref"][2:].split("/"):
                    target = target[key]
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(api)


def test_env_example_has_no_tokens():
    env = dict(line.split("=", 1) for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#"))
    for name in ("API_TOKEN", "N8N_WEBHOOK_TOKEN", "SPLUNK_HEC_TOKEN"):
        assert env[name] == ""
    assert env["SIMULATION_MODE"] == "true"


def test_actual_opa_policy_if_available(golden, tmp_path):
    opa = shutil.which("opa")
    import os
    if opa is None and os.getenv('RESILIX_LIVE_OPA')!='true':
        pytest.skip("OPA CLI not installed or not on PATH")
    payload = tmp_path / "input.json"
    payload.write_text(json.dumps(golden["opa_input"]), encoding="utf-8")
    policies = ROOT / "grc" / "policies"
    if opa:
        cmd=[opa, "eval", "--format=json", "--data", str(policies / "classification.rego"), "--data", str(policies / "escalation.rego"), "--input", str(payload), "data.resilix.incident.decision"]
    else:
        cmd=['docker','exec','-i','resilix-opa','opa','eval','--format=json','--data','/policies/classification.rego','--data','/policies/escalation.rego','--stdin-input','data.resilix.incident.decision']
    result=subprocess.run(cmd,input=None if opa else payload.read_text(encoding='utf8'),check=True,capture_output=True,text=True,encoding='utf8',timeout=30)
    actual = json.loads(result.stdout)["result"][0]["expressions"][0]["value"]
    validate("opa-decision", actual)
    assert actual == golden["expected_opa_decision"]
