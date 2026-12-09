
"""Automated integration tests between BIA, GRC and SOAR."""

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from grc.bia_risk_link import (
    BIA_PATH,
    RISK_PATH,
    IntegrationError,
    build_risk_contexts,
    get_risk_context,
)


ROOT = Path(__file__).resolve().parents[1]

SERVICES_PATH = ROOT / "grc" / "services.csv"
ASSETS_PATH = ROOT / "grc" / "assets.csv"

INCIDENT_PATH = (
    ROOT
    / "docs"
    / "contracts"
    / "examples"
    / "incident-ddos.json"
)


def read_csv(path):
    with path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        return list(csv.DictReader(file))


def write_csv(path, rows):
    with path.open(
        "w", encoding="utf-8", newline=""
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture
def contexts():
    return build_risk_contexts()


# --------------------------------------------------
# Integration with the actual project registers
# --------------------------------------------------

def test_all_risks_linked(contexts):
    risks = read_csv(RISK_PATH)

    assert len(contexts) == len(risks)

    assert {c["risk_id"] for c in contexts} == {
        r["risk_id"] for r in risks
    }


def test_all_bia_services_covered(contexts):
    services = read_csv(BIA_PATH)

    assert {c["service_id"] for c in contexts} == {
        s["service_id"] for s in services
    }


def test_unique_risk_contexts(contexts):
    risk_ids = [c["risk_id"] for c in contexts]

    assert len(risk_ids) == len(set(risk_ids))


def test_risk_distribution(contexts):
    actual = Counter(c["service_id"] for c in contexts)

    expected = Counter(
        r["service_id"] for r in read_csv(RISK_PATH)
    )

    assert actual == expected


def test_grc_business_criticality_matches_bia():
    bia = {
        row["service_id"]: row
        for row in read_csv(BIA_PATH)
    }

    services = {
        row["service_id"]: row
        for row in read_csv(SERVICES_PATH)
    }

    assert set(bia) == set(services)

    for service_id, service in services.items():
        assert int(service["business_criticality"]) == int(
            bia[service_id]["criticality"]
        )


def test_assets_match_services(contexts):
    assets = {
        row["asset_id"]: row
        for row in read_csv(ASSETS_PATH)
    }

    for context in contexts:
        assert context["asset_id"] in assets

        assert (
            assets[context["asset_id"]]["service_id"]
            == context["service_id"]
        )


def test_grc_risk_assessment_preserved(contexts):
    risks = {
        row["risk_id"]: row
        for row in read_csv(RISK_PATH)
    }

    for context in contexts:
        risk = risks[context["risk_id"]]

        assert context["risk_score"] == int(
            risk["risk_score"]
        )
        assert context["risk_level"] == risk["risk_level"]


@pytest.mark.parametrize(
    "service_id, criticality, rto, rpo",
    [
        ("SVC-PORTAL-DEMO", 4, 240, 60),
        ("SVC-TRANSFER-DEMO", 5, 60, 15),
        ("SVC-REPORTING-DEMO", 2, 1440, 480),
    ],
)
def test_business_recovery_context(
    contexts, service_id, criticality, rto, rpo
):
    linked = [
        c for c in contexts
        if c["service_id"] == service_id
    ]

    assert linked

    for context in linked:
        assert context["business_criticality"] == criticality
        assert context["rto_minutes"] == rto
        assert context["rpo_minutes"] == rpo
        assert context["workaround"].strip()


def test_simulation_and_human_approval(contexts):
    for context in contexts:
        assert context["simulation"] is True
        assert context["human_approval_required"] is True
        assert (
            context["recovery_objectives_hypothetical"]
            is True
        )


def test_ddos_incident_contract_alignment():
    incident = json.loads(
        INCIDENT_PATH.read_text(encoding="utf-8-sig")
    )

    context = get_risk_context(incident["risk_id"])

    assert context["risk_id"] == incident["risk_id"]
    assert context["service_id"] == incident["service_id"]
    assert context["attack_type"] == incident["attack_type"]
    assert context["simulation"] == incident["simulation"]

    assert (
        context["human_approval_required"]
        == incident["human_approval_required"]
    )


def test_unknown_risk_rejected():
    with pytest.raises(
        IntegrationError, match="Unknown risk_id"
    ):
        get_risk_context("RISK-UNKNOWN-TEST")


def test_source_files_not_modified():
    paths = [BIA_PATH, RISK_PATH]

    before = {
        path: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }

    build_risk_contexts()
    get_risk_context("RISK-001")

    after = {
        path: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }

    assert before == after


# --------------------------------------------------
# Negative tests using temporary CSV files only
# --------------------------------------------------

@pytest.fixture
def temporary_registers(tmp_path):
    bia = tmp_path / "bia.csv"
    risks = tmp_path / "risk_register.csv"

    bia.write_bytes(BIA_PATH.read_bytes())
    risks.write_bytes(RISK_PATH.read_bytes())

    return bia, risks


def test_unknown_service_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows[0]["service_id"] = "UNKNOWN-SERVICE"
    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="Unknown BIA service"
    ):
        build_risk_contexts(bia, risks)


def test_duplicate_service_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(bia)
    rows.append(dict(rows[0]))
    write_csv(bia, rows)

    with pytest.raises(
        IntegrationError, match="Duplicate service_id"
    ):
        build_risk_contexts(bia, risks)


def test_duplicate_risk_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows.append(dict(rows[0]))
    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="Duplicate risk_id"
    ):
        build_risk_contexts(bia, risks)


def test_non_simulated_risk_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows[0]["simulation"] = "false"
    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="non-simulated record"
    ):
        build_risk_contexts(bia, risks)


def test_non_simulated_service_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(bia)
    rows[0]["simulation"] = "false"
    write_csv(bia, rows)

    with pytest.raises(
        IntegrationError, match="non-simulated record"
    ):
        build_risk_contexts(bia, risks)


def test_non_hypothetical_objectives_rejected(
    temporary_registers,
):
    bia, risks = temporary_registers

    rows = read_csv(bia)
    rows[0]["recovery_objectives_hypothetical"] = "false"
    write_csv(bia, rows)

    with pytest.raises(
        IntegrationError,
        match="Recovery objectives must be hypothetical",
    ):
        build_risk_contexts(bia, risks)


@pytest.mark.parametrize(
    "field, value",
    [
        ("criticality", "6"),
        ("criticality", "0"),
        ("rto_minutes", "0"),
        ("rto_minutes", "invalid"),
        ("rpo_minutes", "-1"),
    ],
)
def test_invalid_bia_numbers_rejected(
    temporary_registers, field, value
):
    bia, risks = temporary_registers

    rows = read_csv(bia)
    rows[0][field] = value
    write_csv(bia, rows)

    with pytest.raises(IntegrationError):
        build_risk_contexts(bia, risks)


@pytest.mark.parametrize("value", ["0", "26", "invalid"])
def test_invalid_risk_score_rejected(
    temporary_registers, value
):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows[0]["risk_score"] = value
    write_csv(risks, rows)

    with pytest.raises(IntegrationError):
        build_risk_contexts(bia, risks)


def test_invalid_risk_level_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows[0]["risk_level"] = "unknown"
    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="Invalid GRC risk level"
    ):
        build_risk_contexts(bia, risks)


def test_missing_column_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)

    for row in rows:
        del row["service_id"]

    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="missing columns"
    ):
        build_risk_contexts(bia, risks)


def test_empty_required_field_rejected(
    temporary_registers,
):
    bia, risks = temporary_registers

    rows = read_csv(risks)
    rows[0]["risk_id"] = ""
    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="empty field"
    ):
        build_risk_contexts(bia, risks)


def test_empty_register_rejected(temporary_registers):
    bia, risks = temporary_registers

    header = risks.read_text(
        encoding="utf-8-sig"
    ).splitlines()[0]

    risks.write_text(header + "\n", encoding="utf-8")

    with pytest.raises(
        IntegrationError, match="Empty register"
    ):
        build_risk_contexts(bia, risks)


def test_missing_file_rejected(temporary_registers):
    bia, risks = temporary_registers

    risks.unlink()

    with pytest.raises(
        IntegrationError, match="Missing CSV file"
    ):
        build_risk_contexts(bia, risks)


def test_uncovered_service_rejected(temporary_registers):
    bia, risks = temporary_registers

    rows = [
        row for row in read_csv(risks)
        if row["service_id"] != "SVC-REPORTING-DEMO"
    ]

    write_csv(risks, rows)

    with pytest.raises(
        IntegrationError, match="BIA services without GRC risks"
    ):
        build_risk_contexts(bia, risks)


def test_new_risk_linked_dynamically(temporary_registers):
    bia, risks = temporary_registers

    rows = read_csv(risks)

    new_risk = dict(rows[0])
    new_risk["risk_id"] = "RISK-TEST-NEW"

    rows.append(new_risk)
    write_csv(risks, rows)

    contexts = build_risk_contexts(bia, risks)

    assert len(contexts) == len(rows)

    context = get_risk_context(
        "RISK-TEST-NEW", bia, risks
    )

    assert context["service_id"] == new_risk["service_id"]
    assert context["rto_minutes"] == 240


def test_unknown_risk_specific_exception():
    from grc.bia_risk_link import UnknownRiskError

    with pytest.raises(UnknownRiskError, match="Unknown risk_id"):
        get_risk_context("RISK-UNKNOWN-TEST")


def test_missing_register_is_not_unknown_risk(tmp_path):
    from grc.bia_risk_link import UnknownRiskError

    with pytest.raises(IntegrationError) as exc:
        get_risk_context(
            "RISK-001",
            bia_path=tmp_path / "missing.csv",
            risk_path=RISK_PATH,
        )

    assert not isinstance(exc.value, UnknownRiskError)
