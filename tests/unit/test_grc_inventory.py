
"""
RESILIX AI - GRC Inventory Tests
RESILIXAI-34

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

from grc import validate_assets as validator


class TestGRCInventory(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = Path(self.temp_dir.name)

        self.services = self.directory / "services.csv"
        self.assets = self.directory / "assets.csv"

        shutil.copyfile(
            validator.SERVICES_FILE,
            self.services,
        )

        shutil.copyfile(
            validator.ASSETS_FILE,
            self.assets,
        )

        services_patch = patch.object(
            validator,
            "SERVICES_FILE",
            self.services,
        )

        assets_patch = patch.object(
            validator,
            "ASSETS_FILE",
            self.assets,
        )

        services_patch.start()
        assets_patch.start()

        self.addCleanup(services_patch.stop)
        self.addCleanup(assets_patch.stop)

    def read_csv(self, path):

        with path.open(
            "r", encoding="utf-8-sig", newline=""
        ) as file:

            reader = csv.DictReader(file)

            return reader.fieldnames, list(reader)

    def write_csv(self, path, fields, rows):

        with path.open(
            "w", encoding="utf-8", newline=""
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fields,
            )

            writer.writeheader()
            writer.writerows(rows)

    def validate(self):

        with redirect_stdout(io.StringIO()):
            validator.validate_inventory()

    def test_01_valid_inventory(self):

        self.validate()

    def test_02_duplicate_asset_id(self):

        fields, rows = self.read_csv(self.assets)

        rows[1]["asset_id"] = rows[0]["asset_id"]

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Identifiants dupliques"
        ):
            self.validate()

    def test_03_unknown_service(self):

        fields, rows = self.read_csv(self.assets)

        rows[0]["service_id"] = "SVC-UNKNOWN"

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Service inconnu"
        ):
            self.validate()

    def test_04_invalid_cia_score(self):

        fields, rows = self.read_csv(self.assets)

        rows[0]["confidentiality"] = "6"

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "hors intervalle"
        ):
            self.validate()

    def test_05_inconsistent_business_criticality(self):

        fields, rows = self.read_csv(self.services)

        rows[0]["business_criticality"] = "1"

        self.write_csv(self.services, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Criticite BIA incoherente"
        ):
            self.validate()

    def test_06_missing_column(self):

        fields, rows = self.read_csv(self.assets)

        fields.remove("integrity")

        for row in rows:
            del row["integrity"]

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "En-tetes invalides"
        ):
            self.validate()

    def test_07_non_simulated_asset(self):

        fields, rows = self.read_csv(self.assets)

        rows[0]["simulation"] = "false"

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Actif non simule"
        ):
            self.validate()

    def test_08_missing_asset(self):

        fields, rows = self.read_csv(self.assets)

        rows.pop()

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Nombre d'actifs incorrect"
        ):
            self.validate()

    def test_09_empty_required_field(self):

        fields, rows = self.read_csv(self.assets)

        rows[0]["asset_owner"] = ""

        self.write_csv(self.assets, fields, rows)

        with self.assertRaisesRegex(
            ValueError, "Donnees invalides"
        ):
            self.validate()

    def test_10_missing_csv_file(self):

        self.assets.unlink()

        with self.assertRaisesRegex(
            ValueError, "Fichier introuvable"
        ):
            self.validate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
