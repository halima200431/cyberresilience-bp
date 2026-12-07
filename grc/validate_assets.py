
"""
RESILIX AI - GRC Module
RESILIXAI-34 : Validation du referentiel des actifs et services.

Author: Asma Bensassi Nour
"""

import csv
import sys
from pathlib import Path
from collections import Counter


BASE_DIR = Path(__file__).resolve().parent

SERVICES_FILE = BASE_DIR / "services.csv"
ASSETS_FILE = BASE_DIR / "assets.csv"

EXPECTED_SERVICES = {
    "SVC-PORTAL-DEMO": 4,
    "SVC-TRANSFER-DEMO": 5,
    "SVC-REPORTING-DEMO": 2,
}

SERVICE_FIELDS = {
    "service_id", "service_name", "description",
    "business_criticality", "service_owner", "simulation",
}

ASSET_FIELDS = {
    "asset_id", "service_id", "asset_name", "asset_type",
    "description", "confidentiality", "integrity",
    "availability", "asset_owner", "simulation",
}


def load_csv(path, required_fields):
    """Charge et verifie la structure d'un fichier CSV."""

    if not path.is_file():
        raise ValueError(f"Fichier introuvable : {path.name}")

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        headers = reader.fieldnames or []

        if (
            set(headers) != required_fields
            or len(headers) != len(required_fields)
        ):
            raise ValueError(f"En-tetes invalides : {path.name}")

        rows = list(reader)

        if not rows:
            raise ValueError(f"Fichier vide : {path.name}")

        for index, row in enumerate(rows, start=2):
            if None in row or any(
                value is None or not value.strip()
                for value in row.values()
            ):
                raise ValueError(
                    f"Donnees invalides : {path.name}, ligne {index}"
                )

        return rows


def check_unique(rows, field):
    """Verifie l'unicite des identifiants."""

    values = [row[field] for row in rows]

    if len(values) != len(set(values)):
        raise ValueError(f"Identifiants dupliques : {field}")


def check_score(value, field, identifier):
    """Verifie qu'une note est comprise entre 1 et 5."""

    try:
        score = int(value)
    except ValueError:
        raise ValueError(
            f"{identifier} : {field} doit etre un entier"
        )

    if not 1 <= score <= 5:
        raise ValueError(
            f"{identifier} : {field} hors intervalle [1, 5]"
        )

    return score


def validate_inventory():

    print("=" * 55)
    print("RESILIX AI - GRC INVENTORY VALIDATION")
    print("=" * 55)

    services = load_csv(SERVICES_FILE, SERVICE_FIELDS)
    assets = load_csv(ASSETS_FILE, ASSET_FIELDS)

    print("[OK] Fichiers CSV et en-tetes valides")

    check_unique(services, "service_id")
    check_unique(assets, "asset_id")

    print("[OK] Identifiants uniques")

    service_ids = {row["service_id"] for row in services}

    if service_ids != set(EXPECTED_SERVICES):
        raise ValueError("Referentiel des services non conforme")

    print("[OK] Identifiants compatibles avec la BIA")

    for service in services:

        service_id = service["service_id"]

        criticality = check_score(
            service["business_criticality"],
            "business_criticality",
            service_id,
        )

        if criticality != EXPECTED_SERVICES[service_id]:
            raise ValueError(
                f"Criticite BIA incoherente : {service_id}"
            )

        if service["simulation"].lower() != "true":
            raise ValueError(
                f"Service non simule : {service_id}"
            )

    print("[OK] Criticites metier conformes")

    for asset in assets:

        asset_id = asset["asset_id"]

        if asset["service_id"] not in service_ids:
            raise ValueError(
                f"Service inconnu pour {asset_id}"
            )

        for field in (
            "confidentiality",
            "integrity",
            "availability",
        ):
            check_score(asset[field], field, asset_id)

        if asset["simulation"].lower() != "true":
            raise ValueError(
                f"Actif non simule : {asset_id}"
            )

    print("[OK] Relations actifs-services valides")
    print("[OK] Notes CIA conformes")
    print("[OK] Donnees exclusivement simulees")

    if len(services) != 3:
        raise ValueError("Nombre de services incorrect")

    if len(assets) != 9:
        raise ValueError("Nombre d'actifs incorrect")

    expected_asset_ids = {
        f"AST-{number:03d}" for number in range(1, 10)
    }

    if {row["asset_id"] for row in assets} != expected_asset_ids:
        raise ValueError("Identifiants des actifs non conformes")

    distribution = Counter(
        asset["service_id"] for asset in assets
    )

    for service_id in service_ids:
        if distribution[service_id] != 3:
            raise ValueError(
                f"Nombre d'actifs incorrect : {service_id}"
            )

    print("\n--- INVENTORY SUMMARY ---")
    print(f"Services : {len(services)}")
    print(f"Assets   : {len(assets)}")

    for service_id, count in sorted(distribution.items()):
        print(f"  {service_id} : {count} assets")

    print("\n[SUCCESS] Inventory validation passed.")
    print("=" * 55)


if __name__ == "__main__":
    try:
        validate_inventory()
    except (ValueError, OSError, csv.Error) as error:
        print(f"[ERROR] {error}")
        sys.exit(1)

    sys.exit(0)
