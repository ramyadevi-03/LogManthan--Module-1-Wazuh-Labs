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
from scenario_generator.lab04 import build_fim_alerts


class Lab04Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("lab04-student-001", "lab04", Random(20261204))
        self.questions, self.key = build_assessment(self.scenario)

    def test_scenario_provenance_matches_verified_wazuh_reference(self) -> None:
        validate_scenario(self.scenario)
        provenance = self.scenario["provenance"]
        self.assertEqual(provenance["dataset_type"], "synthetic_training_data")
        self.assertTrue(provenance["student_events_are_synthetic"])
        self.assertTrue(provenance["expected_alerts_are_synthetic"])
        self.assertTrue(provenance["generated_from_verified_wazuh_reference"])
        self.assertEqual(
            provenance["reference_capture"]["reference_file"],
            "04-File-Integrity-Monitoring/validation/verified-fim-alerts.json",
        )
        self.assertEqual(provenance["reference_capture"]["wazuh_version"], "4.14.11")

    def test_hashes_sizes_and_operation_sequence_are_consistent(self) -> None:
        files = {item["role"]: item for item in self.scenario["files"]}
        modified = files["modified"]
        self.assertNotEqual(modified["initial_state"]["sha256"], modified["final_state"]["sha256"])
        self.assertEqual(
            modified["initial_state"]["size_bytes"],
            len(modified["initial_state"]["content"].encode("utf-8")),
        )
        self.assertEqual(
            modified["final_state"]["size_bytes"],
            len(modified["final_state"]["content"].encode("utf-8")),
        )
        events = self.scenario["events"]
        self.assertEqual([event["sequence"] for event in events], list(range(1, 11)))
        self.assertEqual([event["syscheck_event"] for event in events].count("added"), 6)
        self.assertEqual([event["syscheck_event"] for event in events].count("modified"), 3)
        self.assertEqual([event["syscheck_event"] for event in events].count("deleted"), 1)
        self.assertEqual(events[6]["before"]["permissions"], "rw-r--r--")
        self.assertEqual(events[6]["after"]["permissions"], "rw-------")
        self.assertEqual(events[8]["before"]["uid"], 0)
        self.assertEqual(events[8]["after"]["uid"], 65534)

    def test_validator_rejects_broken_hash_and_invalid_file_order(self) -> None:
        wrong_hash = copy.deepcopy(self.scenario)
        wrong_hash["files"][0]["final_state"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "hashes do not match"):
            validate_scenario(wrong_hash)

        invalid_sequence = copy.deepcopy(self.scenario)
        invalid_sequence["events"][4]["before"] = None
        with self.assertRaisesRegex(ValueError, "delete event"):
            validate_scenario(invalid_sequence)

    def test_alert_dataset_uses_verified_rules_but_is_marked_synthetic(self) -> None:
        alerts = build_fim_alerts(self.scenario)
        self.assertEqual(len(alerts["alerts"]), 10)
        self.assertEqual(
            {alert["rule"]["id"] for alert in alerts["alerts"]},
            {"550", "553", "554"},
        )
        self.assertTrue(
            all(alert["provenance"] == "synthetic_expected_alert_based_on_verified_reference" for alert in alerts["alerts"])
        )
        created = next(alert for alert in alerts["alerts"] if alert["syscheck"]["event"] == "added")
        self.assertEqual(created["rule"]["level"], 5)
        modified = next(
            alert
            for alert in alerts["alerts"]
            if alert["syscheck"]["event"] == "modified"
            and alert["syscheck"].get("sha256_before") is not None
        )
        self.assertNotEqual(modified["syscheck"]["sha256_before"], modified["syscheck"]["sha256_after"])
        permissions = next(
            alert
            for alert in alerts["alerts"]
            if alert["syscheck"].get("perm_before") is not None
        )
        self.assertEqual((permissions["syscheck"]["perm_before"], permissions["syscheck"]["perm_after"]), ("rw-r--r--", "rw-------"))

    def test_assessment_grading_and_answer_key_isolation(self) -> None:
        self.assertEqual(len(self.questions["questions"]), 15)
        self.assertEqual(len(self.key["answers"]), 15)
        self.assertTrue(all("answer" not in question for question in self.questions["questions"]))
        correct = {question_id: answer["answer"] for question_id, answer in self.key["answers"].items()}
        result = grade_submission("lab04-student-001", "lab04", correct, self.key)
        self.assertEqual((result["score"], result["correct"], result["total"]), (100, 15, 15))
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("lab04-student-002", "lab04", {}, self.key)

    def test_two_student_outputs_keep_instructor_keys_separate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab04-student-001", "lab04", 1204, 2, root / "students", root / "keys")
            self.assertEqual(
                [scenario["student_id"] for scenario in scenarios],
                ["lab04-student-001", "lab04-student-002"],
            )
            for student_id in ("lab04-student-001", "lab04-student-002"):
                base = root / "students" / student_id / "lab04"
                self.assertTrue((base / "scenario.json").is_file())
                self.assertTrue((base / "fim-alerts.json").is_file())
                self.assertTrue((base / "questions.json").is_file())
                self.assertTrue((base / "assessment-metadata.json").is_file())
                self.assertFalse((base / "answer-key.json").exists())
                student_questions = json.loads((base / "questions.json").read_text(encoding="utf-8"))
                self.assertTrue(all("answer" not in question for question in student_questions["questions"]))
                self.assertTrue((root / "keys" / student_id / "lab04" / "answer-key.json").is_file())

    def test_fifty_student_generation_is_unique_reproducible_and_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scenarios = generate_batch("lab04-student-001", "lab04", 20261204, 50, root / "students", root / "keys")
            self.assertEqual(len(scenarios), 50)
            self.assertEqual(len({scenario["scenario_id"] for scenario in scenarios}), 50)
            self.assertEqual(len({scenario["hostname"] for scenario in scenarios}), 50)
            self.assertEqual(
                len({record["path"] for scenario in scenarios for record in scenario["files"]}),
                300,
            )
            self.assertEqual(
                len({event["path"] for scenario in scenarios for event in scenario["events"]}),
                300,
            )
            self.assertEqual(
                len({event["timestamp"] for scenario in scenarios for event in scenario["events"]}),
                500,
            )
            for scenario in scenarios:
                validate_scenario(scenario)
                files = scenario["files"]
                self.assertTrue(all(record["file_name"].startswith("lab04-") for record in files))
                for record in files:
                    for state_key in ("initial_state", "final_state"):
                        state = record[state_key]
                        if state is not None:
                            self.assertEqual(len(state["sha256"]), 64)
                student_id = scenario["student_id"]
                student_dir = root / "students" / student_id / "lab04"
                self.assertTrue((student_dir / "scenario.json").is_file())
                self.assertTrue((student_dir / "fim-alerts.json").is_file())
                self.assertTrue((root / "keys" / student_id / "lab04" / "answer-key.json").is_file())
                self.assertFalse((student_dir / "answer-key.json").exists())
            repeated = generate_scenario("lab04-student-001", "lab04", Random(20261204))
            self.assertEqual(repeated, scenarios[0])

    def test_generator_rejects_invalid_lab_options_and_counts(self) -> None:
        with self.assertRaises(ValueError):
            generate_batch("lab04-student-001", "lab99", 1, 1, Path("unused"))
        with self.assertRaises(ValueError):
            generate_batch("lab04-student-001", "lab04", 1, 0, Path("unused"))
        with self.assertRaisesRegex(ValueError, "only for lab01"):
            generate_scenario("lab04-student-001", "lab04", Random(1), {"rule": {}})


if __name__ == "__main__":
    unittest.main()
