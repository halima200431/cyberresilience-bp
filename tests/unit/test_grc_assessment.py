
"""
RESILIX AI - Risk Assessment Tests
RESILIXAI-36 / 37 / 38 / 39
"""

import copy
import unittest

from grc.assess_risks import (
    calculate_score,
    calculate_level,
    read_register,
    validate_assessment,
)


class TestGRCAssessment(unittest.TestCase):

    def setUp(self):

        _, rows = read_register()

        self.rows = copy.deepcopy(rows)

    def test_01_valid_assessment(self):

        self.assertTrue(
            validate_assessment(self.rows)
        )

    def test_02_score_and_level_boundaries(self):

        for p in range(1, 6):
            for i in range(1, 6):

                with self.subTest(p=p, i=i):

                    self.assertEqual(
                        calculate_score(p, i),
                        p * i,
                    )

        expected = {
            1: "low",
            5: "low",
            6: "moderate",
            10: "moderate",
            11: "high",
            15: "high",
            16: "critical",
            25: "critical",
        }

        for score, level in expected.items():

            self.assertEqual(
                calculate_level(score), level
            )

    def test_03_invalid_probability(self):

        self.rows[0]["probability"] = "6"

        with self.assertRaisesRegex(
            ValueError, "Invalid probability"
        ):
            validate_assessment(self.rows)

    def test_04_invalid_impact(self):

        self.rows[0]["impact"] = "0"

        with self.assertRaisesRegex(
            ValueError, "Invalid impact"
        ):
            validate_assessment(self.rows)

    def test_05_incorrect_score(self):

        self.rows[0]["risk_score"] = "2"

        with self.assertRaisesRegex(
            ValueError, "Incorrect score"
        ):
            validate_assessment(self.rows)

    def test_06_incorrect_risk_level(self):

        self.rows[0]["risk_level"] = "low"

        with self.assertRaisesRegex(
            ValueError, "Incorrect level"
        ):
            validate_assessment(self.rows)

    def test_07_missing_controls_or_owner(self):

        for field in ["security_controls", "risk_owner"]:

            rows = copy.deepcopy(self.rows)
            rows[0][field] = ""

            with self.subTest(field=field):

                with self.assertRaisesRegex(
                    ValueError, "Missing field"
                ):
                    validate_assessment(rows)

    def test_08_duplicate_risk(self):

        self.rows.append(
            copy.deepcopy(self.rows[0])
        )

        with self.assertRaisesRegex(
            ValueError, "Duplicate risk identifier"
        ):
            validate_assessment(self.rows)

    def test_09_invalid_assessment_basis(self):

        self.rows[0]["assessment_basis"] = "unknown"

        with self.assertRaisesRegex(
            ValueError, "Invalid assessment basis"
        ):
            validate_assessment(self.rows)


if __name__ == "__main__":

    unittest.main(verbosity=2)
