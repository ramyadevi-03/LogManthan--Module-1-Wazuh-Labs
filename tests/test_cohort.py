from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scenario_generator.cohort import provision_cohort


class CohortProvisioningTests(unittest.TestCase):
    def test_two_student_cohort_creates_six_separate_labs_and_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = provision_cohort(
                "student-001",
                "test-cohort",
                20261207,
                2,
                root / "students",
                root / "keys",
            )
            self.assertEqual(result["dataset_count"], 12)
            self.assertEqual(result["assessment_count"], 12)
            self.assertEqual(result["instructor_key_count"], 12)
            for student in ("student-001", "student-002"):
                for lab in ("lab01", "lab02", "lab03", "lab04", "lab05", "lab06"):
                    student_lab = root / "students" / "test-cohort" / "students" / student / lab
                    key_file = root / "keys" / "test-cohort" / student / lab / "answer-key.json"
                    self.assertTrue((student_lab / "scenario.json").is_file())
                    self.assertTrue((student_lab / "questions.json").is_file())
                    self.assertTrue(key_file.is_file())
                    self.assertFalse((student_lab / "answer-key.json").exists())
            manifest = json.loads(
                (root / "students" / "test-cohort" / "cohort-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["student_ids"], ["student-001", "student-002"])
            self.assertEqual(len(manifest["packs"]), 12)

    def test_existing_cohort_is_not_overwritten_or_partially_written(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "students"
            keys = root / "keys"
            existing = output / "cohort"
            existing.mkdir(parents=True)
            marker = existing / "preserve.txt"
            marker.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                provision_cohort("student-001", "cohort", 1, 1, output, keys)
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
            self.assertFalse(keys.exists())

    def test_student_data_and_keys_cannot_share_or_nest_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "separate directory trees"):
                provision_cohort("student-001", "cohort", 1, 1, root, root / "cohort" / "nested-keys")
            self.assertEqual(list(root.iterdir()), [])

    def test_explicit_overwrite_replaces_only_the_named_cohort(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "students"
            keys = root / "keys"
            existing_cohort = output / "cohort"
            existing_keys = keys / "cohort"
            (existing_cohort / "students" / "student-001").mkdir(parents=True)
            (existing_keys / "student-001").mkdir(parents=True)
            (existing_cohort / "preserve-if-not-explicit.txt").write_text("old", encoding="utf-8")
            result = provision_cohort(
                "student-001",
                "cohort",
                7,
                1,
                output,
                keys,
                overwrite_existing=True,
            )
            self.assertEqual(result["dataset_count"], 6)
            self.assertFalse((existing_cohort / "preserve-if-not-explicit.txt").exists())
            self.assertTrue((existing_cohort / "students" / "student-001" / "lab01" / "scenario.json").is_file())
            self.assertTrue((existing_keys / "student-001" / "lab06" / "answer-key.json").is_file())

    def test_same_seed_reproduces_scenario_ids_across_all_labs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = provision_cohort(
                "student-001", "first", 20261207, 2, root / "students", root / "keys"
            )
            second = provision_cohort(
                "student-001", "second", 20261207, 2, root / "students", root / "keys"
            )
            first_ids = [(pack["student_id"], pack["lab_id"], pack["scenario_id"]) for pack in first["packs"]]
            second_ids = [(pack["student_id"], pack["lab_id"], pack["scenario_id"]) for pack in second["packs"]]
            self.assertEqual(first_ids, second_ids)


if __name__ == "__main__":
    unittest.main()
