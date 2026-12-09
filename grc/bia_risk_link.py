
"""Read-only integration between BIA and GRC risk data."""

import argparse
import csv
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

BIA_PATH = ROOT / "grc" / "bia.csv"
RISK_PATH = ROOT / "grc" / "risk_register.csv"

BIA_FIELDS = {
    "service_id",
    "name",
    "criticality",
    "rto_minutes",
    "rpo_minutes",
    "recovery_objectives_hypothetical",
    "workaround",
    "simulation",
}

RISK_FIELDS = {
    "risk_id",
    "service_id",
    "asset_id",
    "attack_type",
    "risk_name",
    "risk_score",
    "risk_level",
    "simulation",
}


class IntegrationError(ValueError):
    """Raised when BIA and GRC data are inconsistent."""

class UnknownRiskError(IntegrationError):
    """Raised when a risk identifier is not found."""

def load_records(path, required_fields):
    """Load and validate required CSV fields."""

    path = Path(path)

    if not path.is_file():
        raise IntegrationError(f"Missing CSV file: {path}")

    with path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)

        missing = required_fields - set(reader.fieldnames or [])

        if missing:
            raise IntegrationError(
                f"{path.name}: missing columns {sorted(missing)}"
            )

        rows = list(reader)

    if not rows:
        raise IntegrationError(f"Empty register: {path.name}")

    for line, row in enumerate(rows, start=2):
        for field in required_fields:
            if not (row.get(field) or "").strip():
                raise IntegrationError(
                    f"{path.name}:{line}: empty field {field}"
                )

        if row["simulation"].strip().lower() != "true":
            raise IntegrationError(
                f"{path.name}:{line}: non-simulated record"
            )

    return rows


def unique_index(rows, key):
    """Index records while rejecting duplicate identifiers."""

    index = {}

    for row in rows:
        identifier = row[key]

        if identifier in index:
            raise IntegrationError(
                f"Duplicate {key}: {identifier}"
            )

        index[identifier] = row

    return index


def read_integer(value, field, minimum, maximum=None):
    """Convert a CSV field to a bounded integer."""

    try:
        number = int(value)
    except (ValueError, TypeError) as exc:
        raise IntegrationError(
            f"Invalid integer for {field}: {value}"
        ) from exc

    if number < minimum:
        raise IntegrationError(f"Invalid {field}: {number}")

    if maximum is not None and number > maximum:
        raise IntegrationError(f"Invalid {field}: {number}")

    return number


def build_risk_contexts(
    bia_path=BIA_PATH,
    risk_path=RISK_PATH,
):
    """Join each GRC risk with its BIA business service."""

    services = load_records(bia_path, BIA_FIELDS)
    risks = load_records(risk_path, RISK_FIELDS)

    service_index = unique_index(services, "service_id")
    unique_index(risks, "risk_id")

    contexts = []
    covered_services = set()

    for risk in risks:
        service_id = risk["service_id"]

        if service_id not in service_index:
            raise IntegrationError(
                f"Unknown BIA service: {service_id}"
            )

        service = service_index[service_id]

        if (
            service["recovery_objectives_hypothetical"]
            .strip()
            .lower()
            != "true"
        ):
            raise IntegrationError(
                f"Recovery objectives must be hypothetical: "
                f"{service_id}"
            )

        risk_level = risk["risk_level"]

        if risk_level not in {
            "low", "moderate", "high", "critical"
        }:
            raise IntegrationError(
                f"Invalid GRC risk level: {risk_level}"
            )

        context = {
            "risk_id": risk["risk_id"],
            "risk_name": risk["risk_name"],
            "service_id": service_id,
            "service_name": service["name"],
            "asset_id": risk["asset_id"],
            "attack_type": risk["attack_type"],
            "risk_score": read_integer(
                risk["risk_score"], "risk_score", 1, 25
            ),
            "risk_level": risk_level,
            "business_criticality": read_integer(
                service["criticality"], "criticality", 1, 5
            ),
            "rto_minutes": read_integer(
                service["rto_minutes"], "rto_minutes", 1
            ),
            "rpo_minutes": read_integer(
                service["rpo_minutes"], "rpo_minutes", 0
            ),
            "workaround": service["workaround"],
            "recovery_objectives_hypothetical": True,
            "human_approval_required": True,
            "simulation": True,
        }

        contexts.append(context)
        covered_services.add(service_id)

    uncovered = set(service_index) - covered_services

    if uncovered:
        raise IntegrationError(
            f"BIA services without GRC risks: {sorted(uncovered)}"
        )

    return contexts


def get_risk_context(
    risk_id,
    bia_path=BIA_PATH,
    risk_path=RISK_PATH,
):
    """Return the enriched context for one risk identifier."""

    contexts = build_risk_contexts(bia_path, risk_path)

    for context in contexts:
        if context["risk_id"] == risk_id:
            return context

    raise UnknownRiskError(f"Unknown risk_id: {risk_id}")


def main():
    parser = argparse.ArgumentParser(
        description="Validate BIA/GRC risk associations"
    )

    parser.add_argument("--risk-id")
    args = parser.parse_args()

    try:
        if args.risk_id:
            context = get_risk_context(args.risk_id)

            print(
                json.dumps(
                    context,
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            contexts = build_risk_contexts()

            print("BIA/GRC INTEGRATION OK")
            print(f"Linked risks: {len(contexts)}")

            service_ids = sorted(
                {item["service_id"] for item in contexts}
            )

            print(f"Covered services: {len(service_ids)}")

            for service_id in service_ids:
                count = sum(
                    item["service_id"] == service_id
                    for item in contexts
                )

                print(f"{service_id}: {count} risk(s)")

    except (IntegrationError, OSError, csv.Error) as exc:
        parser.exit(1, f"Integration error: {exc}\n")


if __name__ == "__main__":
    main()
