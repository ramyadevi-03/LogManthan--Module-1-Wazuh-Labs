from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from random import Random

from answer_key_generator.generate import build_assessment
from grading.grade import grade_submission
from scenario_generator.generator import generate_batch, generate_scenario, validate_scenario


class Lab03Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("lab03-student-001", "lab03", Random(20261204))
        self.questions, self.key = build_assessment(self.scenario)

    def test_scenario_provenance_schema_and_verified_rule_results(self) -> None:
        validate_scenario(self.scenario)
        provenance = self.scenario["provenance"]
        self.assertEqual(provenance["dataset_type"], "synthetic_training_data")
        self.assertTrue(provenance["generated_from_verified_wazuh_reference"])
        self.assertTrue(provenance["expected_outputs_are_synthetic"])
        self.assertEqual(provenance["reference_outputs"], "03-Rules-and-Alert-Generation/validation/verified-rule-testing-outputs.json")
        events = {
            event["sample_id"]: event
            for session in self.scenario["sessions"]
            for event in session["events"]
        }
        self.assertEqual(events["failed-auth"]["expected_result"]["rule"]["id"], "100311")
        self.assertEqual(events["access-denied"]["expected_result"]["rule"]["id"], "100312")
        self.assertEqual(events["config-change"]["expected_result"]["rule"]["level"], 8)
        self.assertEqual(events["routine-health"]["expected_result"]["rule"]["level"], 0)
        self.assertEqual(events["parent-only"]["expected_result"]["rule"]["id"], "100310")
        self.assertEqual(events["malformed-custom"]["expected_result"]["decoder"]["name"], "lm_lab02_custom_app")
        self.assertIsNone(events["malformed-custom"]["expected_result"]["rule"])

    def test_generation_is_reproducible(self) -> None:
        first = generate_scenario("lab03-student-001", "lab03", Random(77))
        second = generate_scenario("lab03-student-001", "lab03", Random(77))
        self.assertEqual(first, second)

    def test_frequency_answers_come_from_verified_event_outcomes(self) -> None:
        session_map = {session["session_id"]: session for session in self.scenario["sessions"]}
        threshold = session_map["frequency-at-threshold"]["events"]
        below = session_map["frequency-below-threshold"]["events"]
        mixed = session_map["frequency-different-sources"]["events"]
        outside = session_map["frequency-outside-timeframe"]["events"]
        rule_id = self.scenario["frequency_rule"]["rule_id"]
        matches = lambda events: sum(
            event["expected_result"]["rule"] is not None
            and event["expected_result"]["rule"]["id"] == rule_id
            for event in events
        )
        self.assertEqual((matches(below), matches(threshold), matches(mixed), matches(outside)), (0, 1, 0, 0))
        self.assertEqual([event["delay_before_seconds"] for event in outside], [0, 21, 21, 21])
        self.assertEqual(self.key["answers"]["Q11"]["answer"], 4)
        self.assertEqual(self.key["answers"]["Q15"]["answer"], 1)

    def test_question_and_answer_key_shape_and_mcq_options(self) -> None:
        self.assertEqual(len(self.questions["questions"]), 15)
        self.assertEqual(len(self.key["answers"]), 15)
        self.assertTrue(all("answer" not in question for question in self.questions["questions"]))
        for question_id in ("Q01", "Q09"):
            question = next(item for item in self.questions["questions"] if item["id"] == question_id)
            option_ids = [option["id"] for option in question["options"]]
            option_texts = [option["text"] for option in question["options"]]
            self.assertEqual(len(option_ids), len(set(option_ids)))
            self.assertEqual(len(option_texts), len(set(option_texts)))
            self.assertIn(self.key["answers"][question_id]["answer"], option_ids)

    def test_grading_correct_missing_invalid_and_cross_student_answers(self) -> None:
        correct = {question_id: item["answer"] for question_id, item in self.key["answers"].items()}
        full = grade_submission("lab03-student-001", "lab03", correct, self.key)
        self.assertEqual((full["score"], full["correct"], full["total"]), (100, 15, 15))
        partial = grade_submission(
            "lab03-student-001",
            "lab03",
            {"Q01": "Z", "Q12": "not-a-number", "Q99": "unexpected"},
            self.key,
        )
        self.assertEqual(partial["score"], 0)
        self.assertEqual(partial["unknown_question_ids"], ["Q99"])
        self.assertEqual(partial["results"][0]["status"], "incorrect")
        self.assertEqual(partial["results"][1]["status"], "missing")
        self.assertEqual(partial["results"][11]["status"], "incorrect")
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("lab03-student-002", "lab03", {}, self.key)

    def test_two_student_outputs_keep_keys_separate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab03-student-001", "lab03", 991, 2, root / "students", root / "keys")
            self.assertEqual([scenario["student_id"] for scenario in scenarios], ["lab03-student-001", "lab03-student-002"])
            for student_id in ("lab03-student-001", "lab03-student-002"):
                base = root / "students" / student_id / "lab03"
                self.assertTrue((base / "scenario.json").is_file())
                self.assertTrue((base / "decoded-outputs.json").is_file())
                self.assertTrue((base / "questions.json").is_file())
                self.assertFalse((base / "answer-key.json").exists())
                questions = json.loads((base / "questions.json").read_text(encoding="utf-8"))
                self.assertTrue(all("answer" not in question for question in questions["questions"]))
                self.assertTrue((root / "keys" / student_id / "lab03" / "answer-key.json").is_file())

    def test_fifty_students_have_unique_individualized_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab03-student-001", "lab03", 20261204, 50, root / "students", root / "keys")
            self.assertEqual(len(scenarios), 50)
            self.assertEqual(len({scenario["scenario_id"] for scenario in scenarios}), 50)
            self.assertEqual(len({scenario["hostname"] for scenario in scenarios}), 50)
            self.assertEqual(len({scenario["host_ip"] for scenario in scenarios}), 50)
            ssh_usernames = {
                next(
                    event["username"]
                    for session in scenario["sessions"]
                    for event in session["events"]
                    if event["sample_id"] == "builtin-ssh"
                )
                for scenario in scenarios
            }
            self.assertEqual(len(ssh_usernames), 50)
            timestamps = {
                event["timestamp"]
                for scenario in scenarios
                for session in scenario["sessions"]
                for event in session["events"]
            }
            self.assertEqual(len(timestamps), 50 * 25)
            for scenario in scenarios:
                student_id = scenario["student_id"]
                student_dir = root / "students" / student_id / "lab03"
                key_path = root / "keys" / student_id / "lab03" / "answer-key.json"
                self.assertTrue((student_dir / "scenario.json").is_file())
                self.assertTrue((student_dir / "decoded-outputs.json").is_file())
                self.assertTrue(key_path.is_file())
                self.assertFalse((student_dir / "answer-key.json").exists())
            self.assertFalse((root / "students" / "lab03-student-001" / "lab01" / "answer-key.json").exists())

    def test_generator_rejects_bad_count_unknown_lab_and_reference_alert(self) -> None:
        with self.assertRaises(ValueError):
            generate_batch("lab03-student-001", "lab99", 1, 1, Path("unused"))
        with self.assertRaises(ValueError):
            generate_batch("lab03-student-001", "lab03", 1, 0, Path("unused"))
        with self.assertRaisesRegex(ValueError, "only for lab01"):
            generate_scenario("lab03-student-001", "lab03", Random(1), {"rule": {}})


if __name__ == "__main__":
    unittest.main()
