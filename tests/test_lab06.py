from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from random import Random

from answer_key_generator.generate import build_assessment
from grading.grade import grade_submission
from scenario_generator.generator import generate_batch, generate_scenario, validate_scenario


class Lab06Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("lab06-student-001", "lab06", Random(20261207))
        self.questions, self.key = build_assessment(self.scenario)

    def test_synthetic_provenance_and_live_capture_reference(self) -> None:
        validate_scenario(self.scenario)
        provenance = self.scenario["provenance"]
        self.assertEqual(provenance["dataset_type"], "synthetic_training_data")
        self.assertTrue(provenance["vulnerability_records_are_synthetic"])
        self.assertTrue(provenance["derived_from_native_reference_captures"])
        self.assertEqual(provenance["live_capture_status"], "native_vulnerability_reconciliation_verified")
        self.assertIn("pre-remediation", provenance["reference_captures"])
        self.assertIn("post-remediation", provenance["reference_captures"])
        self.assertEqual(provenance["reference_captures"]["pre-remediation"]["target_cve_package_records"], 2)
        self.assertEqual(provenance["reference_captures"]["post-remediation"]["target_cve_package_records"], 0)

    def test_actual_cve_package_and_score_consistency(self) -> None:
        self.assertEqual(len(self.scenario["vulnerabilities"]), 2)
        self.assertEqual({item["cve_id"] for item in self.scenario["vulnerabilities"]}, {"CVE-2023-38545"})
        curl = next(item for item in self.scenario["vulnerabilities"] if item["package"] == "curl-minimal")
        self.assertEqual(curl["installed_version"], "8.0.1-1.amzn2023.0.1")
        self.assertEqual(curl["fixed_version"], "8.21.0-5.amzn2023.0.5")
        self.assertEqual(curl["cvss_score"], 8.1)
        self.assertEqual(curl["severity"], "HIGH")
        self.assertEqual(curl["scanner_condition"], "Package less than 8.3.0-1.amzn2023.0.2")
        self.assertEqual(self.scenario["remediation_outcomes"]["resolved_package_records"], 2)
        self.assertEqual(self.scenario["remediation_outcomes"]["remaining_package_records"], 0)

    def test_validator_rejects_unverified_cve_or_remediation_state(self) -> None:
        altered = copy.deepcopy(self.scenario)
        altered["vulnerabilities"][0]["cve_id"] = "CVE-NOT-VERIFIED"
        with self.assertRaisesRegex(ValueError, "unverified"):
            validate_scenario(altered)
        altered = copy.deepcopy(self.scenario)
        altered["remediation_outcomes"]["remaining_package_records"] = 1
        with self.assertRaisesRegex(ValueError, "outcomes"):
            validate_scenario(altered)

    def test_assessment_grading_and_answer_key_separation(self) -> None:
        self.assertEqual(len(self.questions["questions"]), 15)
        self.assertEqual(len(self.key["answers"]), 15)
        correct = {item_id: item["answer"] for item_id, item in self.key["answers"].items()}
        result = grade_submission("lab06-student-001", "lab06", correct, self.key)
        self.assertEqual((result["score"], result["correct"], result["total"]), (100.0, 15, 15))
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("lab06-student-002", "lab06", {}, self.key)

    def test_two_and_fifty_student_packs_are_unique_and_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            two = generate_batch("lab06-student-001", "lab06", 20261207, 2, root / "students", root / "keys")
            self.assertEqual(len(two), 2)
            self.assertEqual(len({item["scenario_id"] for item in two}), 2)
            for scenario in two:
                student = root / "students" / scenario["student_id"] / "lab06"
                self.assertTrue((student / "scenario.json").is_file())
                self.assertTrue((student / "questions.json").is_file())
                self.assertFalse((student / "answer-key.json").exists())
                self.assertTrue((root / "keys" / scenario["student_id"] / "lab06" / "answer-key.json").is_file())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fifty = generate_batch("lab06-student-001", "lab06", 20261207, 50, root / "students", root / "keys")
            self.assertEqual(len(fifty), 50)
            self.assertEqual(len({item["scenario_id"] for item in fifty}), 50)
            self.assertEqual(len({item["hostname"] for item in fifty}), 50)
            for scenario in fifty:
                validate_scenario(scenario)
                student = root / "students" / scenario["student_id"] / "lab06"
                self.assertFalse((student / "answer-key.json").exists())
                self.assertTrue((root / "keys" / scenario["student_id"] / "lab06" / "answer-key.json").is_file())

    def test_invalid_lab_and_count_fail_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "students"
            keys = Path(temporary) / "keys"
            with self.assertRaises(ValueError):
                generate_batch("lab06-student-001", "lab99", 1, 1, output, keys)
            with self.assertRaises(ValueError):
                generate_batch("lab06-student-001", "lab06", 1, 0, output, keys)
            self.assertFalse(output.exists())
            self.assertFalse(keys.exists())


if __name__ == "__main__":
    unittest.main()
