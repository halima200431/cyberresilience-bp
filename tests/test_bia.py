
from pathlib import Path

import pandas as pd
import pytest


ROOT = Path(__file__).resolve().parents[1]
BIA_PATH = ROOT / "grc" / "bia.csv"
DOC_PATH = ROOT / "docs" / "grc" / "bia-assumptions.md"

EXPECTED_SERVICES = {
    "SVC-PORTAL-DEMO",
    "SVC-TRANSFER-DEMO",
    "SVC-REPORTING-DEMO",
}

REQUIRED_COLUMNS = {
    "service_id",
    "name",
    "description",
    "simulation",
    "owner",
    "business_processes",
    "dependencies",
    "operational_impact",
    "financial_impact",
    "reputational_impact",
    "compliance_impact",
    "operational_score",
    "financial_score",
    "reputational_score",
    "compliance_score",
    "criticality",
    "criticality_reason",
    "rto_minutes",
    "rpo_minutes",
    "recovery_objectives_hypothetical",
    "recovery_objectives_reason",
    "workaround",
}

SCORE_COLUMNS = [
    "operational_score",
    "financial_score",
    "reputational_score",
    "compliance_score",
]


@pytest.fixture(scope="module")
def bia():
    return pd.read_csv(BIA_PATH, encoding="utf-8")


def test_bia_file_exists():
    assert BIA_PATH.is_file()


def test_required_columns(bia):
    assert REQUIRED_COLUMNS.issubset(bia.columns)


def test_service_count(bia):
    assert len(bia) >= 3


def test_expected_services(bia):
    assert EXPECTED_SERVICES.issubset(
        set(bia["service_id"])
    )


def test_unique_service_ids(bia):
    assert bia["service_id"].is_unique


def test_no_missing_required_values(bia):
    assert not bia[list(REQUIRED_COLUMNS)].isna().any().any()


def test_no_empty_required_values(bia):
    for column in REQUIRED_COLUMNS:
        assert bia[column].astype(str).str.strip().ne("").all()


def test_simulation_only(bia):
    assert bia["simulation"].eq(True).all()


def test_dependencies(bia):
    assert bia["dependencies"].str.split(";").str.len().ge(3).all()


@pytest.mark.parametrize("column", SCORE_COLUMNS)
def test_impact_score_range(bia, column):
    assert pd.api.types.is_integer_dtype(bia[column])
    assert bia[column].between(1, 5).all()


def test_criticality_range(bia):
    assert pd.api.types.is_integer_dtype(bia["criticality"])
    assert bia["criticality"].between(1, 5).all()


def test_criticality_calculation(bia):
    expected = bia[SCORE_COLUMNS].max(axis=1)
    assert bia["criticality"].eq(expected).all()


@pytest.mark.parametrize(
    "service_id,expected",
    [
        ("SVC-PORTAL-DEMO", 4),
        ("SVC-TRANSFER-DEMO", 5),
        ("SVC-REPORTING-DEMO", 2),
    ],
)
def test_expected_criticality(bia, service_id, expected):
    service = bia.set_index("service_id").loc[service_id]
    assert service["criticality"] == expected


def test_rto_values(bia):
    assert pd.api.types.is_integer_dtype(bia["rto_minutes"])
    assert bia["rto_minutes"].gt(0).all()


def test_rpo_values(bia):
    assert pd.api.types.is_integer_dtype(bia["rpo_minutes"])
    assert bia["rpo_minutes"].ge(0).all()


def test_hypothetical_recovery_objectives(bia):
    assert bia["recovery_objectives_hypothetical"].eq(True).all()


@pytest.mark.parametrize(
    "service_id,rto,rpo",
    [
        ("SVC-PORTAL-DEMO", 240, 60),
        ("SVC-TRANSFER-DEMO", 60, 15),
        ("SVC-REPORTING-DEMO", 1440, 480),
    ],
)
def test_expected_recovery_objectives(bia, service_id, rto, rpo):
    service = bia.set_index("service_id").loc[service_id]

    assert service["rto_minutes"] == rto
    assert service["rpo_minutes"] == rpo


def test_workarounds_documented(bia):
    assert bia["workaround"].str.strip().ne("").all()


@pytest.mark.parametrize(
    "column",
    [
        "criticality_reason",
        "recovery_objectives_reason",
        "workaround",
    ],
)
def test_no_encoding_corruption(bia, column):
    assert not bia[column].str.contains("?", regex=False).any()
    assert not bia[column].str.contains("\ufffd", regex=False).any()


def test_assumptions_documentation_exists():
    assert DOC_PATH.is_file()


def test_assumptions_documentation_not_empty():
    content = DOC_PATH.read_text(encoding="utf-8")
    assert content.strip()


def test_services_documented(bia):
    content = DOC_PATH.read_text(encoding="utf-8")

    for service_id in bia["service_id"]:
        assert service_id in content


def test_recovery_objectives_documented():
    content = DOC_PATH.read_text(encoding="utf-8")

    assert "RTO" in content
    assert "RPO" in content
    assert "recovery_objectives_hypothetical" in content
