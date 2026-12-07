
"""
RESILIX AI - GRC Module
RESILIXAI-35 : Risk scenarios validation.

Author: Asma Bensassi Nour
"""

import csv
import json
import re
import sys

from pathlib import Path
from collections import Counter


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

RISKS_FILE = BASE_DIR / "risk_register.csv"
ASSETS_FILE = BASE_DIR / "assets.csv"
SERVICES_FILE = BASE_DIR / "services.csv"

CONTRACT_EXAMPLE = (
    PROJECT_DIR
    / "docs"
    / "contracts"
    / "examples"
    / "incident-ddos.json"
)

REQUIRED_FIELDS = {
    "risk_id",
    "service_id",
    "asset_id",
    "risk_name",
    "attack_type",
    "threat",
    "vulnerability",
    "risk_description",
    "business_impact",
    "cia_impact",
    "simulation",
}


def load_csv(path, required_fields):

    if not path.is_file():
        raise ValueError(f"Fichier introuvable : {path.name}")

    with path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file)
        headers = reader.fieldnames or []

        if (
            not required_fields.issubset(headers)
            or len(headers) != len(set(headers))
        ):
            raise ValueError(
                f"En-tetes invalides : {path.name}"
            )

        rows = list(reader)

        if not rows:
            raise ValueError(f"Fichier vide : {path.name}")

        for row in rows:

            if None in row:
                raise ValueError(
                    f"Colonnes excedentaires : {path.name}"
                )

            for field in required_fields:
                value = row.get(field)

                if value is None or not value.strip():
                    raise ValueError(
                        f"Champ obligatoire vide : {field}"
                    )

        return rows


def find_risk(risks, attack_type, service_id):
    """Recherche un risque par type d'attaque et service."""

    matches = [
        risk for risk in risks
        if risk["attack_type"].strip().casefold()
        == attack_type.strip().casefold()
        and risk["service_id"] == service_id
    ]

    if len(matches) > 1:
        raise ValueError("Correspondance ambigue")

    return matches[0] if matches else None


def validate_risks():

    print("=" * 55)
    print("RESILIX AI - RISK REGISTER VALIDATION")
    print("=" * 55)

    risks = load_csv(RISKS_FILE, REQUIRED_FIELDS)

    assets = load_csv(
        ASSETS_FILE,
        {"asset_id", "service_id"},
    )

    services = load_csv(
        SERVICES_FILE,
        {"service_id"},
    )

    print("[OK] Structure CSV valide")

    asset_mapping = {
        asset["asset_id"]: asset["service_id"]
        for asset in assets
    }

    service_ids = {
        service["service_id"]
        for service in services
    }

    if len(asset_mapping) != len(assets):
        raise ValueError("Actifs dupliques dans le referentiel")

    if len(service_ids) != len(services):
        raise ValueError("Services dupliques dans le referentiel")

    risk_ids = set()
    correlation_keys = set()

    if len(risks) < 6:
        raise ValueError("Minimum de six risques non atteint")

    for risk in risks:

        risk_id = risk["risk_id"]
        asset_id = risk["asset_id"]
        service_id = risk["service_id"]

        if not re.fullmatch(r"RISK-\d{3}", risk_id):
            raise ValueError(
                f"Format risk_id invalide : {risk_id}"
            )

        if risk_id in risk_ids:
            raise ValueError(
                f"Identifiant duplique : {risk_id}"
            )

        risk_ids.add(risk_id)

        if service_id not in service_ids:
            raise ValueError(
                f"Service inconnu : {service_id}"
            )

        if asset_id not in asset_mapping:
            raise ValueError(
                f"Actif inconnu : {asset_id}"
            )

        if asset_mapping[asset_id] != service_id:
            raise ValueError(
                f"Relation actif-service invalide : {risk_id}"
            )

        cia = risk["cia_impact"].split("|")

        if (
            not set(cia).issubset({"C", "I", "A"})
            or len(cia) != len(set(cia))
        ):
            raise ValueError(
                f"Impact CIA invalide : {risk_id}"
            )

        if risk["simulation"].lower() != "true":
            raise ValueError(
                f"Risque non simule : {risk_id}"
            )

        correlation_key = (
            risk["attack_type"].strip().casefold(),
            service_id,
        )

        if correlation_key in correlation_keys:
            raise ValueError(
                f"Correlation ambigue : {risk_id}"
            )

        correlation_keys.add(correlation_key)

    print("[OK] Identifiants de risques uniques")
    print("[OK] Relations risques-actifs-services valides")
    print("[OK] Impacts CIA valides")
    print("[OK] Donnees marquees comme simulees")
    print("[OK] Cles de correlation uniques")

    with CONTRACT_EXAMPLE.open(
        "r", encoding="utf-8-sig"
    ) as file:
        incident = json.load(file)

    matched_risk = find_risk(
        risks,
        incident["attack_type"],
        incident["service_id"],
    )

    if (
        matched_risk is None
        or matched_risk["risk_id"] != incident["risk_id"]
    ):
        raise ValueError(
            "Incompatibilite avec le contrat incident DDoS"
        )

    print("[OK] Contrat incident DDoS compatible")

    distribution = Counter(
        risk["service_id"] for risk in risks
    )

    if set(distribution) != service_ids:
        raise ValueError(
            "Certains services ne possedent aucun risque"
        )

    print("\n--- RISK REGISTER SUMMARY ---")
    print(f"Risques identifies : {len(risks)}")

    for service_id, count in sorted(distribution.items()):
        print(f"  {service_id} : {count} risques")

    print(
        "\n[SUCCESS] Risk register validation passed."
    )


if __name__ == "__main__":
    try:
        validate_risks()

    except (
        ValueError,
        OSError,
        csv.Error,
        KeyError,
        TypeError,
    ) as error:

        print(f"[ERROR] {error}")
        sys.exit(1)

    sys.exit(0)
