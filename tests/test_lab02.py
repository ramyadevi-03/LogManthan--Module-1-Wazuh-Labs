from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from random import Random

from answer_key_generator.generate import build_assessment
from grading.grade import grade_submission
from scenario_generator.generator import generate_batch, generate_scenario, validate_scenario


class Lab02Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = generate_scenario("student-001", "lab02", Random(12345))
        self.questions, self.key = build_assessment(self.scenario)

    def test_scenario_schema_and_provenance(self) -> None:
        validate_scenario(self.scenario)
        provenance = self.scenario["provenance"]
        self.assertEqual(provenance["dataset_type"], "synthetic_training_data")
        self.assertTrue(provenance["generated_from_verified_wazuh_reference"])
        self.assertTrue(provenance["expected_outputs_are_synthetic"])
        self.assertEqual(
            provenance["reference_outputs"],
            "02-Log-Analysis-and-Decoders/validation/verified-decoding-outputs.json",
        )
        malformed = next(item for item in self.scenario["samples"] if item["sample_id"] == "custom-malformed")
        self.assertEqual(malformed["expected_decoding"]["decoder"]["name"], "lm_lab02_custom_app")
        self.assertFalse(malformed["expected_decoder_matched"])
        self.assertEqual(malformed["expected_decoding"]["fields"], {})

    def test_generation_is_reproducible(self) -> None:
        first = generate_scenario("student-001", "lab02", Random(42))
        second = generate_scenario("student-001", "lab02", Random(42))
        self.assertEqual(first, second)

    def test_invalid_source_ip_is_rejected(self) -> None:
        altered = json.loads(json.dumps(self.scenario))
        next(item for item in altered["samples"] if item["sample_id"] == "custom-app")["expected_decoding"]["fields"][
            "srcip"
        ] = "not-an-ip"
        with self.assertRaisesRegex(ValueError, "source IP"):
            validate_scenario(altered)

    def test_assessment_is_derived_and_mcq_options_are_valid(self) -> None:
        question = self.questions["questions"][0]
        option_ids = [option["id"] for option in question["options"]]
        option_text = [option["text"] for option in question["options"]]
        self.assertEqual(len(option_ids), 4)
        self.assertEqual(len(option_ids), len(set(option_ids)))
        self.assertEqual(len(option_text), len(set(option_text)))
        self.assertEqual(
            next(option["text"] for option in question["options"] if option["id"] == self.key["answers"]["Q01"]["answer"]),
            "sshd",
        )
        samples = {sample["sample_id"]: sample["expected_decoding"] for sample in self.scenario["samples"]}
        self.assertEqual(self.key["answers"]["Q03"]["answer"], samples["linux-auth"]["fields"]["srcip"])
        self.assertEqual(self.key["answers"]["Q04"]["answer"], samples["system-service"]["fields"]["srcuser"])
        self.assertEqual(self.key["answers"]["Q05"]["answer"], "web-accesslog")
        self.assertEqual(self.key["answers"]["Q06"]["answer"], 401)
        self.assertEqual(self.key["answers"]["Q07"]["answer"], samples["custom-app"]["fields"]["app"])
        self.assertEqual(self.key["answers"]["Q10"]["answer"], "custom-malformed")
        self.assertEqual(self.key["answers"]["Q11"]["answer"], samples["linux-auth"]["predecoder"]["timestamp"])
        self.assertEqual(self.key["answers"]["Q12"]["answer"], samples["custom-app"]["predecoder"]["program_name"])
        self.assertEqual(
            self.key["answers"]["Q13"]["answer"],
            next(item for item in self.scenario["samples"] if item["sample_id"] == "systemd-service")["raw"].split(
                "systemd[1]: ", 1
            )[1],
        )
        self.assertTrue(all("answer" not in item for item in self.questions["questions"]))

    def test_grading_correct_missing_invalid_unknown_and_cross_student(self) -> None:
        correct = {question_id: item["answer"] for question_id, item in self.key["answers"].items()}
        full = grade_submission("student-001", "lab02", correct, self.key)
        self.assertEqual((full["score"], full["correct"], full["total"]), (100, 13, 13))
        partial = grade_submission("student-001", "lab02", {"Q01": "Z", "Q06": "not-a-number", "Q99": "x"}, self.key)
        self.assertEqual(partial["score"], 0)
        self.assertEqual(partial["unknown_question_ids"], ["Q99"])
        self.assertEqual(partial["results"][0]["status"], "incorrect")
        self.assertEqual(partial["results"][1]["status"], "missing")
        with self.assertRaisesRegex(ValueError, "does not belong"):
            grade_submission("student-002", "lab02", {}, self.key)

    def test_two_student_files_and_answer_keys_are_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scenarios = generate_batch("student-001", "lab02", 20261204, 2, root / "students", root / "keys")
            self.assertEqual([item["student_id"] for item in scenarios], ["student-001", "student-002"])
            for student_id in ("student-001", "student-002"):
                base = root / "students" / student_id / "lab02"
                self.assertTrue((base / "scenario.json").is_file())
                self.assertTrue((base / "questions.json").is_file())
                self.assertTrue((base / "decoded-outputs.json").is_file())
                self.assertFalse((base / "answer-key.json").exists())
                self.assertTrue((root / "keys" / student_id / "lab02" / "answer-key.json").is_file())

    def test_fifty_student_generation_has_unique_training_values(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scenarios = generate_batch("student-001", "lab02", 20261204, 50, root / "students", root / "keys")
            self.assertEqual(len(scenarios), 50)
            self.assertEqual(len({item["scenario_id"] for item in scenarios}), 50)
            self.assertEqual(len({item["endpoint"]["hostname"] for item in scenarios}), 50)
            self.assertEqual(len({item["endpoint"]["ip_address"] for item in scenarios}), 50)
            sample_by_id = [
                {sample["sample_id"]: sample for sample in scenario["samples"]}
                for scenario in scenarios
            ]
            self.assertEqual(
                len({sample["expected_decoding"]["predecoder"]["timestamp"] for samples in sample_by_id for sample in samples.values()}),
                300,
            )
            for key in ("srcuser",):
                values = {
                    samples["custom-app"]["expected_decoding"]["fields"][key]
                    for samples in sample_by_id
                }
                self.assertEqual(len(values), 50)
            for key in ("app", "action", "status"):
                values = {
                    samples["custom-app"]["expected_decoding"]["fields"][key]
                    for samples in sample_by_id
                }
                self.assertEqual(len(values), 50)
            source_ips = {
                samples[sample_id]["expected_decoding"]["fields"]["srcip"]
                for samples in sample_by_id
                for sample_id in ("linux-auth", "web-access", "custom-app")
            }
            self.assertEqual(len(source_ips), 150)
            for scenario in scenarios:
                student_id = scenario["student_id"]
                self.assertTrue((root / "students" / student_id / "lab02" / "scenario.json").is_file())
                self.assertTrue((root / "keys" / student_id / "lab02" / "answer-key.json").is_file())
            self.assertFalse((root / "students" / "student-001" / "lab01" / "answer-key.json").exists())

    def test_generator_rejects_unknown_lab_and_invalid_count(self) -> None:
        with self.assertRaises(ValueError):
            generate_batch("student-001", "lab99", 1, 1, Path("unused"))
        with self.assertRaises(ValueError):
            generate_batch("student-001", "lab02", 1, 0, Path("unused"))


if __name__ == "__main__":
    unittest.main()
