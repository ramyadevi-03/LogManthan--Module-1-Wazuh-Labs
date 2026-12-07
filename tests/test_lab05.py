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
from scenario_generator.lab05 import CHECKS, POLICY_ID


class Lab05Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("lab05-student-001", "lab05", Random(20261205))
        self.questions, self.key = build_assessment(self.scenario)

    def test_synthetic_provenance_uses_verified_actual_wazuh_captures(self) -> None:
        validate_scenario(self.scenario)
        provenance = self.scenario["provenance"]
        self.assertEqual(provenance["dataset_type"], "synthetic_training_data")
        self.assertTrue(provenance["assessment_results_are_synthetic"])
        self.assertTrue(provenance["generated_from_verified_wazuh_reference"])
        self.assertEqual(set(provenance["reference_captures"]), {"initial", "remediated"})
        self.assertEqual(self.scenario["policy_id"], POLICY_ID)
        self.assertEqual(len(self.scenario["initial_assessment"]["checks"]), 10)

    def test_generated_configuration_matches_rule_results_and_scores(self) -> None:
        initial = self.scenario["initial_assessment"]
        post = self.scenario["remediated_assessment"]
        self.assertEqual(initial["check_counts"]["total"], len(CHECKS))
        self.assertEqual(initial["check_counts"]["passed"] + initial["check_counts"]["failed"], 10)
        self.assertEqual(initial["check_counts"]["not_applicable"], 0)
        self.assertEqual(post["check_counts"], {"total": 10, "passed": 10, "failed": 0, "not_applicable": 0})
        self.assertEqual(initial["score"], initial["check_counts"]["passed"] * 10)
        self.assertEqual(post["score"], 100)
        self.assertEqual(
            len(self.scenario["remediation_actions"]),
            initial["check_counts"]["failed"],
        )
        self.assertEqual(
            len(self.scenario["transitions"]),
            initial["check_counts"]["failed"],
        )
        self.assertTrue(all(item["before"] == "failed" and item["after"] == "passed" for item in self.scenario["transitions"]))

    def test_policy_condition_semantics_and_configuration_are_individualized(self) -> None:
        checks = {check["id"]: check for check in self.scenario["initial_assessment"]["checks"]}
        self.assertEqual(checks["105506"]["condition"], "any")
        self.assertEqual(checks["105505"]["condition"], "none")
        self.assertEqual(checks["105501"]["condition"], "all")
        self.assertTrue(
            any(
                self.scenario["configurations"]["initial"][path] != self.scenario["configurations"]["remediated"][path]
                for path in self.scenario["configurations"]["initial"]
            )
        )
        for check in self.scenario["initial_assessment"]["checks"]:
            self.assertIn(check["file"], self.scenario["configurations"]["initial"] | {
                "/opt/logmanthan-labs/lab05/live/security": "directory exists"
            })

    def test_validator_rejects_inconsistent_results_and_score(self) -> None:
        altered = copy.deepcopy(self.scenario)
        altered["initial_assessment"]["score"] = 100
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            validate_scenario(altered)
        altered = copy.deepcopy(self.scenario)
        check = altered["initial_assessment"]["checks"][0]
        check["result"] = "failed" if check["result"] == "passed" else "passed"
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            validate_scenario(altered)

    def test_assessment_questions_answers_and_grading(self) -> None:
        self.assertEqual(len(self.questions["questions"]), 15)
        self.assertEqual(len(self.key["answers"]), 15)
        self.assertTrue(all("answer" not in question for question in self.questions["questions"]))
        correct = {question_id: item["answer"] for question_id, item in self.key["answers"].items()}
        result = grade_submission("lab05-student-001", "lab05", correct, self.key)
        self.assertEqual((result["score"], result["correct"], result["total"]), (100, 15, 15))
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("lab05-student-002", "lab05", {}, self.key)

    def test_two_student_outputs_keep_keys_separate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab05-student-001", "lab05", 505, 2, root / "students", root / "keys")
            self.assertEqual(len(scenarios), 2)
            self.assertEqual(len({scenario["scenario_id"] for scenario in scenarios}), 2)
            self.assertEqual(len({scenario["hostname"] for scenario in scenarios}), 2)
            for scenario in scenarios:
                student_id = scenario["student_id"]
                student = root / "students" / student_id / "lab05"
                self.assertTrue((student / "scenario.json").is_file())
                self.assertTrue((student / "assessment-results.json").is_file())
                self.assertTrue((student / "questions.json").is_file())
                self.assertFalse((student / "answer-key.json").exists())
                questions = json.loads((student / "questions.json").read_text(encoding="utf-8"))
                self.assertTrue(all("answer" not in question for question in questions["questions"]))
                self.assertTrue((root / "keys" / student_id / "lab05" / "answer-key.json").is_file())

    def test_fifty_student_generation_is_unique_reproducible_and_key_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab05-student-001", "lab05", 20261205, 50, root / "students", root / "keys")
            self.assertEqual(len(scenarios), 50)
            self.assertEqual(len({item["scenario_id"] for item in scenarios}), 50)
            self.assertEqual(len({item["hostname"] for item in scenarios}), 50)
            initial_configs = [item["configurations"]["initial"] for item in scenarios]
            self.assertGreater(len({json.dumps(item, sort_keys=True) for item in initial_configs}), 1)
            for scenario in scenarios:
                validate_scenario(scenario)
                student = root / "students" / scenario["student_id"] / "lab05"
                self.assertTrue((student / "scenario.json").is_file())
                self.assertTrue((student / "assessment-results.json").is_file())
                self.assertTrue((root / "keys" / scenario["student_id"] / "lab05" / "answer-key.json").is_file())
                self.assertFalse((student / "answer-key.json").exists())
            repeated = generate_scenario("lab05-student-001", "lab05", Random(20261205))
            self.assertEqual(repeated, scenarios[0])

    def test_invalid_lab_count_and_reference_alert_fail_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "students"
            keys = Path(temporary) / "keys"
            with self.assertRaises(ValueError):
                generate_batch("lab05-student-001", "lab99", 1, 1, output, keys)
            with self.assertRaises(ValueError):
                generate_batch("lab05-student-001", "lab05", 1, 0, output, keys)
            self.assertFalse(output.exists())
            self.assertFalse(keys.exists())
        with self.assertRaisesRegex(ValueError, "only for lab01"):
            from scenario_generator.generator import generate_scenario as route_scenario

            route_scenario("lab05-student-001", "lab05", Random(1), {"rule": {}})


if __name__ == "__main__":
    unittest.main()
