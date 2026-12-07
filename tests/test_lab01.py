from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from random import Random

from answer_key_generator.generate import build_assessment
from grading.grade import grade_submission
from scenario_generator.generator import generate_batch, generate_scenario, validate_scenario


class Lab01Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("student-001", "lab01", Random(12345))
        self.questions, self.key = build_assessment(self.scenario)

    def test_scenario_schema_and_provenance(self) -> None:
        validate_scenario(self.scenario)
        self.assertEqual(self.scenario["provenance"]["dataset_type"], "synthetic_training_data")
        self.assertFalse(self.scenario["provenance"]["generated_from_real_wazuh_capture"])
        invalid = {**self.scenario, "provenance": {"dataset_type": "live", "generated_from_real_wazuh_capture": True}}
        with self.assertRaisesRegex(ValueError, "provenance"):
            validate_scenario(invalid)

    def test_endpoint_and_scenario_ids_are_unique(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scenarios = generate_batch("student-001", "lab01", 99, 50, root / "students", root / "keys")
            self.assertEqual(len({item["scenario_id"] for item in scenarios}), 50)
            for scenario in scenarios:
                self.assertEqual(len({item["agent_id"] for item in scenario["endpoints"]}), 3)
                self.assertEqual(len({item["hostname"] for item in scenario["endpoints"]}), 3)
                self.assertEqual(len({item["ip_address"] for item in scenario["endpoints"]}), 3)
                self.assertTrue((root / "students" / scenario["student_id"] / "lab01" / "scenario.json").is_file())
                self.assertTrue((root / "keys" / scenario["student_id"] / "lab01" / "answer-key.json").is_file())

    def test_generation_is_reproducible(self) -> None:
        first = generate_scenario("student-001", "lab01", Random(42))
        second = generate_scenario("student-001", "lab01", Random(42))
        self.assertEqual(first, second)

    def test_real_alert_reference_produces_labelled_synthetic_scenario(self) -> None:
        reference = {
            "timestamp": "2026-12-04T07:18:57.490+0000",
            "agent": {"id": "001", "name": "lab-linux-agent", "ip": "192.168.160.5"},
            "location": "/var/log/lab/auth.log",
            "rule": {
                "id": "5710",
                "level": 5,
                "description": "sshd: Attempt to login using a non-existent user",
            },
            "full_log": (
                "Dec 04 07:18:55 lab-linux-agent sshd[4242]: Failed password for invalid user "
                "labuser from 192.0.2.44 port 42424 ssh2"
            ),
        }
        scenario = generate_scenario("student-001", "lab01", Random(42), reference)
        event = scenario["events"][0]
        origin = next(item for item in scenario["endpoints"] if item["agent_id"] == event["originating_agent_id"])
        self.assertEqual(scenario["provenance"]["dataset_type"], "synthetic_training_data")
        self.assertTrue(scenario["provenance"]["generated_from_real_wazuh_capture"])
        self.assertEqual(event["provenance"], "synthetic_training_data")
        self.assertEqual(event["log_source"], reference["location"])
        self.assertEqual(event["alert"]["rule_id"], reference["rule"]["id"])
        self.assertEqual(event["alert"]["severity"], reference["rule"]["level"])
        self.assertIn(origin["hostname"], event["raw"])
        self.assertNotIn(reference["agent"]["name"], event["raw"])
        self.assertEqual(
            scenario["provenance"]["reference_capture"]["capture_timestamp"],
            "2026-12-04T07:18:57.490000+00:00",
        )
        validate_scenario(scenario)

    def test_invalid_real_alert_reference_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "required Wazuh alert fields"):
            generate_scenario("student-001", "lab01", Random(42), {"agent": {}})

    def test_answer_key_is_derived_from_scenario_and_mcq_is_valid(self) -> None:
        answers = self.key["answers"]
        disconnected = next(item for item in self.scenario["endpoints"] if item["status"] == "disconnected")
        question = self.questions["questions"][0]
        option_ids = [item["id"] for item in question["options"]]
        option_text = [item["text"] for item in question["options"]]
        self.assertEqual(len(option_ids), len(set(option_ids)))
        self.assertEqual(len(option_text), len(set(option_text)))
        self.assertEqual(len(option_text), 3)
        self.assertEqual(
            next(item["text"] for item in question["options"] if item["id"] == answers["Q01"]["answer"]),
            disconnected["hostname"],
        )
        event = self.scenario["events"][0]
        origin = next(item for item in self.scenario["endpoints"] if item["agent_id"] == event["originating_agent_id"])
        expected = {
            "Q02": disconnected["ip_address"],
            "Q03": disconnected["agent_id"],
            "Q04": f"{disconnected['os']['name']} {disconnected['os']['version']}",
            "Q05": 2,
            "Q06": event["log_source"],
            "Q07": event["alert"]["rule_id"],
            "Q08": event["alert"]["severity"],
            "Q09": origin["hostname"],
        }
        self.assertEqual(
            {question_id: specification["answer"] for question_id, specification in answers.items() if question_id != "Q01"},
            expected,
        )

    def test_grading_correct_missing_invalid_and_unknown_answers(self) -> None:
        correct = {key: value["answer"] for key, value in self.key["answers"].items()}
        full = grade_submission("student-001", "lab01", correct, self.key)
        self.assertEqual(full["score"], 100)
        partial = grade_submission("student-001", "lab01", {"Q01": "Z", "Q05": "not-a-number", "Q99": "x"}, self.key)
        self.assertEqual(partial["score"], 0)
        self.assertEqual(len(partial["unknown_question_ids"]), 1)
        self.assertEqual(partial["results"][0]["status"], "incorrect")
        self.assertEqual(partial["results"][1]["status"], "missing")

    def test_answer_key_cross_student_isolation(self) -> None:
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("student-002", "lab01", {}, self.key)

    def test_student_files_and_answer_key_are_separated(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            generated_root = Path(temp_dir) / "student-files"
            key_root = Path(temp_dir) / "keys"
            first, second = generate_batch("student-001", "lab01", 2026, 2, generated_root, key_root)
            self.assertEqual(first["student_id"], "student-001")
            self.assertEqual(second["student_id"], "student-002")
            for student in ("student-001", "student-002"):
                base = generated_root / student / "lab01"
                self.assertTrue((base / "scenario.json").is_file())
                self.assertTrue((base / "questions.json").is_file())
                self.assertFalse((base / "answer-key.json").exists())
                question_data = json.loads((base / "questions.json").read_text(encoding="utf-8"))
                self.assertTrue(all("answer" not in item for item in question_data["questions"]))
            self.assertTrue((key_root / "student-001" / "lab01" / "answer-key.json").is_file())
            self.assertTrue((key_root / "student-002" / "lab01" / "answer-key.json").is_file())

    def test_generator_rejects_unsupported_lab_and_bad_count(self) -> None:
        with self.assertRaises(ValueError):
            generate_batch("student-001", "lab99", 1, 1, Path("unused"))
        with self.assertRaises(ValueError):
            generate_batch("student-001", "lab01", 1, 0, Path("unused"))


if __name__ == "__main__":
    unittest.main()
