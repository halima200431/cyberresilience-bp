
"""
RESILIX AI - GRC Risk Assessment
RESILIXAI-36 / 37 / 38 / 39
Author: Asma Bensassi Nour
"""

import argparse
import csv
import sys

from pathlib import Path
from collections import Counter


RISKS_FILE = Path(__file__).resolve().parent / "risk_register.csv"

ASSESSMENT_FIELDS = [
    "probability",
    "probability_rationale",
    "impact",
    "impact_rationale",
    "risk_score",
    "risk_level",
    "assessment_basis",
    "security_controls",
    "risk_owner",
    "treatment_strategy",
    "status",
]

PROBABILITY_SCALE = {
    1: "Very unlikely",
    2: "Unlikely",
    3: "Possible",
    4: "Likely",
    5: "Very likely",
}

IMPACT_SCALE = {
    1: "Negligible",
    2: "Minor",
    3: "Moderate",
    4: "Major",
    5: "Severe",
}


# Hypothetical academic assessments.
# P, I, probability rationale, impact rationale,
# proposed controls, simulated risk owner.

ASSESSMENTS = {
    "RISK-001": (
        4, 4,
        "Portail suppose expose sur Internet",
        "Interruption importante du portail bancaire",
        "Anti-DDoS | WAF | Rate limiting | Monitoring",
        "Responsable infrastructure",
    ),
    "RISK-002": (
        3, 5,
        "Exfiltration possible apres compromission",
        "Exposition majeure des donnees clients",
        "DLP | Encryption | RBAC | Audit logs",
        "Responsable securite des donnees",
    ),
    "RISK-003": (
        4, 4,
        "Authentification supposee exposee",
        "Compromission de comptes utilisateurs",
        "MFA | Account lockout | SOC alerts",
        "Responsable IAM",
    ),
    "RISK-004": (
        3, 5,
        "Manipulation transactionnelle envisageable",
        "Pertes financieres majeures simulees",
        "Dual approval | Fraud detection | Transaction monitoring",
        "Responsable operations bancaires",
    ),
    "RISK-005": (
        3, 5,
        "Faiblesses applicatives supposees",
        "Compromission de la base transactionnelle",
        "Parameterized queries | Input validation | SAST | DAST",
        "Responsable applications",
    ),
    "RISK-006": (
        4, 4,
        "API supposee accessible aux clients",
        "Degradation importante du service de virements",
        "API Gateway | Rate limiting | RBAC | Monitoring",
        "Responsable securite reseau",
    ),
    "RISK-007": (
        3, 3,
        "Infection malveillante envisageable",
        "Interruption significative du reporting interne",
        "EDR | Offline backups | Hardening | Patch management",
        "Responsable securite operationnelle",
    ),
    "RISK-008": (
        3, 3,
        "Modification non autorisee envisageable",
        "Production de rapports incorrects",
        "Integrity checks | Audit logs | RBAC",
        "Responsable data",
    ),
    "RISK-009": (
        3, 3,
        "Permissions excessives supposees",
        "Divulgation significative de rapports internes",
        "DLP | RBAC | Encryption | Access review",
        "Responsable reporting",
    ),
    "RISK-010": (
        3, 5,
        "Compromission de comptes privilegies possible",
        "Prise de controle critique des services",
        "PAM | MFA | Least privilege | Access review",
        "Responsable IAM",
    ),
    "RISK-011": (
        4, 3,
        "Exposition publique supposee du portail",
        "Collecte potentielle d informations techniques sensibles",
        "WAF | Exposure review | Hardening | SOC monitoring",
        "Responsable securite reseau",
    ),
}


def calculate_score(probability, impact):

    if type(probability) is not int or probability not in range(1, 6):
        raise ValueError("Invalid probability")

    if type(impact) is not int or impact not in range(1, 6):
        raise ValueError("Invalid impact")

    return probability * impact


def calculate_level(score):

    if type(score) is not int or not 1 <= score <= 25:
        raise ValueError("Invalid risk score")

    if score <= 5:
        return "low"

    if score <= 10:
        return "moderate"

    if score <= 15:
        return "high"

    return "critical"


def read_register():

    with RISKS_FILE.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file)

        return list(reader.fieldnames or []), list(reader)


def enrich_register(rows):

    risk_ids = [row["risk_id"] for row in rows]

    if (
        len(risk_ids) != len(ASSESSMENTS)
        or set(risk_ids) != set(ASSESSMENTS)
    ):
        raise ValueError(
            "Unexpected risk identifiers"
        )

    for row in rows:

        risk_id = row["risk_id"]

        p, i, p_reason, i_reason, controls, owner = (
            ASSESSMENTS[risk_id]
        )

        score = calculate_score(p, i)

        values = {
            "probability": str(p),
            "probability_rationale": p_reason,
            "impact": str(i),
            "impact_rationale": i_reason,
            "risk_score": str(score),
            "risk_level": calculate_level(score),
            "assessment_basis": "inherent",
            "security_controls": controls,
            "risk_owner": owner,
            "treatment_strategy": "mitigate",
            "status": "open",
        }

        for field, value in values.items():

            previous = row.get(field)

            if previous not in (None, "", value):
                raise ValueError(
                    f"Existing assessment differs: {risk_id}/{field}"
                )

        row.update(values)

    return rows


def validate_assessment(rows):

    if len(rows) < 6:
        raise ValueError("Insufficient risks")

    risk_ids = set()

    for row in rows:

        risk_id = row["risk_id"]

        if risk_id in risk_ids:
            raise ValueError("Duplicate risk identifier")

        risk_ids.add(risk_id)

        for field in ASSESSMENT_FIELDS:

            if not str(row.get(field) or "").strip():
                raise ValueError(
                    f"Missing field: {risk_id}/{field}"
                )

        probability = int(row["probability"])
        impact = int(row["impact"])
        score = int(row["risk_score"])

        expected_score = calculate_score(
            probability, impact
        )

        if score != expected_score:
            raise ValueError(
                f"Incorrect score: {risk_id}"
            )

        if row["risk_level"] != calculate_level(score):
            raise ValueError(
                f"Incorrect level: {risk_id}"
            )

        if row["assessment_basis"] != "inherent":
            raise ValueError(
                f"Invalid assessment basis: {risk_id}"
            )

        if row["treatment_strategy"] not in {
            "mitigate", "avoid", "transfer", "accept"
        }:
            raise ValueError(
                f"Invalid treatment strategy: {risk_id}"
            )

        if row["status"] not in {
            "open", "in_treatment", "closed"
        }:
            raise ValueError(
                f"Invalid status: {risk_id}"
            )

    return True


def write_register(fields, rows):

    fields = list(dict.fromkeys(
        fields + ASSESSMENT_FIELDS
    ))

    temporary_file = RISKS_FILE.with_suffix(".csv.tmp")

    with temporary_file.open(
        "w", encoding="utf-8", newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
        )

        writer.writeheader()
        writer.writerows(rows)

    temporary_file.replace(RISKS_FILE)


def print_summary(rows):

    print("=" * 55)
    print("RESILIX AI - GRC RISK ASSESSMENT")
    print("=" * 55)

    for row in rows:

        print(
            f"{row['risk_id']} | "
            f"P={row['probability']} | "
            f"I={row['impact']} | "
            f"Score={row['risk_score']} | "
            f"{row['risk_level'].upper()}"
        )

    distribution = Counter(
        row["risk_level"] for row in rows
    )

    print("\n--- SUMMARY ---")
    print(f"Total risks: {len(rows)}")

    for level in ["critical", "high", "moderate", "low"]:

        print(
            f"{level.upper()}: "
            f"{distribution.get(level, 0)}"
        )

    print("\n[SUCCESS] Risk assessment validated.")


def main():

    parser = argparse.ArgumentParser()

    mode = parser.add_mutually_exclusive_group(
        required=True
    )

    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--check", action="store_true")

    args = parser.parse_args()

    fields, rows = read_register()

    if args.apply:

        rows = enrich_register(rows)

        validate_assessment(rows)

        write_register(fields, rows)

    else:

        validate_assessment(rows)

    print_summary(rows)


if __name__ == "__main__":

    try:
        main()

    except (ValueError, OSError, KeyError, csv.Error) as error:

        print(f"[ERROR] {error}")
        sys.exit(1)

    sys.exit(0)
