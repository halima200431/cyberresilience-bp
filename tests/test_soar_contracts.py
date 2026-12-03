
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "docs" / "contracts"


def load_json(path):
    with path.open(encoding="utf-8") as file:
        return json.load(file)


SCHEMA = load_json(CONTRACTS / "incident.schema.json")

EXAMPLE = load_json(
    CONTRACTS / "examples" / "incident-ddos.json"
)

VALIDATOR = Draft202012Validator(
    SCHEMA,
    format_checker=FormatChecker()
)


def test_schema_is_valid():
    Draft202012Validator.check_schema(SCHEMA)


def test_valid_incident():
    assert VALIDATOR.is_valid(EXAMPLE)


@pytest.mark.parametrize(
    "field",
    SCHEMA["required"]
)
def test_missing_required_field(field):
    incident = EXAMPLE.copy()
    del incident[field]

    assert not VALIDATOR.is_valid(incident)


@pytest.mark.parametrize(
    "field,value",
    [
        ("service_id", "UNKNOWN-SERVICE"),
        ("severity", "invalid"),
        ("human_approval_required", False),
        ("simulation", False),
        ("simulation", "true"),
        ("timestamp", "invalid-date"),
        ("timestamp", "2026-02-30T10:30:00Z"),
        ("timestamp", "2026-12-03T10:30:00+01:00"),
        ("schema_version", "2.0"),
        ("workflow_action", "activate_pca"),
        ("event_id", ""),
        ("incident_id", ""),
    ]
)
def test_invalid_field_value(field, value):
    incident = EXAMPLE.copy()
    incident[field] = value

    assert not VALIDATOR.is_valid(incident)


def test_unknown_property():
    incident = EXAMPLE.copy()
    incident["unknown_field"] = "unexpected"

    assert not VALIDATOR.is_valid(incident)


@pytest.mark.parametrize(
    "service_id",
    [
        "SVC-PORTAL-DEMO",
        "SVC-TRANSFER-DEMO",
        "SVC-REPORTING-DEMO",
    ]
)
def test_known_services(service_id):
    incident = EXAMPLE.copy()
    incident["service_id"] = service_id

    assert VALIDATOR.is_valid(incident)
