
"""
RESILIX AI - GRC Risk Register Tests
RESILIXAI-35

Author: Asma Bensassi Nour
"""

import csv
import io
import shutil
import tempfile
import unittest

from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

from grc import validate_risks as validator


class TestGRCRisks(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.risks_file = (
            Path(self.temp_dir.name)
            / "risk_register.csv"
        )

        shutil.copyfile(
            validator.RISKS_FILE,
            self.risks_file,
        )

        risk_patch = patch.object(
            validator,
            "RISKS_FILE",
            self.risks_file,
        )

        risk_patch.start()
        self.addCleanup(risk_patch.stop)

    def read_csv(self):

        with self.risks_file.open(
            "r", encoding="utf-8-sig", newline=""
        ) as file:

            reader = csv.DictReader(file)

            return reader.fieldnames, list(reader)

    def write_csv(self, fields, rows):

        with self.risks_file.open(
            "w", encoding="utf-8", newline=""
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fields,
            )

            writer.writeheader()
            writer.writerows(rows)

    def change_field(self, index, field, value):

        fields, rows = self.read_csv()

        rows[index][field] = value

        self.write_csv(fields, rows)

    def validate(self):

        with redirect_stdout(io.StringIO()):
            validator.validate_risks()

    def test_01_valid_register(self):

        self.validate()

    def test_02_duplicate_risk(self):

        self.change_field(
            1, "risk_id", "RISK-001"
        )

        with self.assertRaisesRegex(
            ValueError, "Identifiant duplique"
        ):
            self.validate()

    def test_03_unknown_asset(self):

        self.change_field(
            0, "asset_id", "AST-999"
        )

        with self.assertRaisesRegex(
            ValueError, "Actif inconnu"
        ):
            self.validate()

    def test_04_unknown_service(self):

        self.change_field(
            0, "service_id", "SVC-UNKNOWN"
        )

        with self.assertRaisesRegex(
            ValueError, "Service inconnu"
        ):
            self.validate()

    def test_05_invalid_asset_service_relation(self):

        self.change_field(
            0, "service_id", "SVC-TRANSFER-DEMO"
        )

        with self.assertRaisesRegex(
            ValueError, "Relation actif-service invalide"
        ):
            self.validate()

    def test_06_invalid_cia(self):

        self.change_field(
            0, "cia_impact", "X"
        )

        with self.assertRaisesRegex(
            ValueError, "Impact CIA invalide"
        ):
            self.validate()

    def test_07_non_simulated_risk(self):

        self.change_field(
            0, "simulation", "false"
        )

        with self.assertRaisesRegex(
            ValueError, "Risque non simule"
        ):
            self.validate()

    def test_08_insufficient_risks(self):

        fields, rows = self.read_csv()

        self.write_csv(fields, rows[:5])

        with self.assertRaisesRegex(
            ValueError, "Minimum de six risques"
        ):
            self.validate()

    def test_09_empty_required_field(self):

        self.change_field(
            0, "threat", ""
        )

        with self.assertRaisesRegex(
            ValueError, "Champ obligatoire vide"
        ):
            self.validate()

    def test_10_ddos_correlation(self):

        _, rows = self.read_csv()

        result = validator.find_risk(
            rows,
            "DDoS",
            "SVC-PORTAL-DEMO",
        )

        self.assertIsNotNone(result)

        self.assertEqual(
            result["risk_id"],
            "RISK-001",
        )

    def test_11_unknown_attack(self):

        _, rows = self.read_csv()

        result = validator.find_risk(
            rows,
            "Unknown Attack",
            "SVC-PORTAL-DEMO",
        )

        self.assertIsNone(result)

    def test_12_contract_mismatch(self):

        self.change_field(
            0, "risk_id", "RISK-099"
        )

        with self.assertRaisesRegex(
            ValueError, "Incompatibilite avec le contrat"
        ):
            self.validate()

    def test_13_ambiguous_correlation(self):

        self.change_field(
            1, "attack_type", "DDoS"
        )

        with self.assertRaisesRegex(
            ValueError, "Correlation ambigue"
        ):
            self.validate()

    def test_14_invalid_risk_id(self):

        self.change_field(
            0, "risk_id", "INVALID"
        )

        with self.assertRaisesRegex(
            ValueError, "Format risk_id invalide"
        ):
            self.validate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
