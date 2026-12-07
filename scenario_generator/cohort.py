"""Provision all six synthetic lab packs for a non-overwriting student cohort."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import uuid
from typing import Any

from scenario_generator.generator import _cohort_ids, _validate_id, generate_batch


LAB_IDS = ("lab01", "lab02", "lab03", "lab04", "lab05", "lab06")


def _overlaps(left: Path, right: Path) -> bool:
    left = left.resolve()
    right = right.resolve()
    try:
        left.relative_to(right)
        return True
    except ValueError:
        pass
    try:
        right.relative_to(left)
        return True
    except ValueError:
        return False


def _question_count(path: Path) -> int:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    questions = payload.get("questions")
    if not isinstance(questions, list) or not questions:
        raise ValueError(f"Assessment contains no questions: {path}")
    return len(questions)


def provision_cohort(
    student_id: str,
    cohort_id: str,
    seed: int,
    students: int,
    output_root: Path,
    key_root: Path,
    overwrite_existing: bool = False,
) -> dict[str, Any]:
    _validate_id(student_id, "student_id")
    _validate_id(cohort_id, "cohort_id")
    student_ids = _cohort_ids(student_id, students)
    final_cohort = output_root / cohort_id
    final_keys = key_root / cohort_id
    if _overlaps(final_cohort, final_keys):
        raise ValueError("student datasets and instructor keys must use separate directory trees")
    cohort_exists = final_cohort.exists() or final_cohort.is_symlink()
    keys_exist = final_keys.exists() or final_keys.is_symlink()
    if (cohort_exists or keys_exist) and not overwrite_existing:
        raise FileExistsError(
            "Cohort output already exists; choose a new cohort ID or pass --overwrite-existing"
        )
    if overwrite_existing and cohort_exists != keys_exist:
        raise FileExistsError("Refusing replacement because both student data and key directories must exist")
    if overwrite_existing and (
        not final_cohort.is_dir()
        or final_cohort.is_symlink()
        or not final_keys.is_dir()
        or final_keys.is_symlink()
    ):
        raise ValueError("Existing cohort and key destinations must be real directories")

    output_root.mkdir(parents=True, exist_ok=True)
    key_root.mkdir(parents=True, exist_ok=True)
    staged_cohort = Path(tempfile.mkdtemp(prefix=".cohort-staging-", dir=output_root))
    staged_keys = Path(tempfile.mkdtemp(prefix=".keys-staging-", dir=key_root))
    try:
        staged_students = staged_cohort / "students"
        lab_manifest: list[dict[str, Any]] = []
        for lab_index, lab_id in enumerate(LAB_IDS):
            scenarios = generate_batch(
                student_id,
                lab_id,
                seed + lab_index,
                students,
                staged_students,
                staged_keys,
            )
            for scenario in scenarios:
                student_lab = staged_students / scenario["student_id"] / lab_id
                lab_manifest.append(
                    {
                        "student_id": scenario["student_id"],
                        "lab_id": lab_id,
                        "scenario_id": scenario["scenario_id"],
                        "dataset_path": f"students/{scenario['student_id']}/{lab_id}",
                        "question_count": _question_count(student_lab / "questions.json"),
                    }
                )

        key_files = sorted(staged_keys.glob("*/lab*/answer-key.json"))
        expected_packs = students * len(LAB_IDS)
        if len(lab_manifest) != expected_packs or len(key_files) != expected_packs:
            raise RuntimeError(
                f"Expected {expected_packs} student packs and keys; generated "
                f"{len(lab_manifest)} packs and {len(key_files)} keys"
            )
        manifest = {
            "schema_version": "1.0",
            "cohort_id": cohort_id,
            "seed": seed,
            "student_count": students,
            "lab_count": len(LAB_IDS),
            "student_ids": student_ids,
            "dataset_count": len(lab_manifest),
            "assessment_count": len(lab_manifest),
            "instructor_key_count": len(key_files),
            "instructor_keys_separate": True,
            "labs": list(LAB_IDS),
            "packs": lab_manifest,
        }
        (staged_cohort / "cohort-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        backup_suffix = uuid.uuid4().hex
        backup_cohort = output_root / f".{cohort_id}.backup-{backup_suffix}"
        backup_keys = key_root / f".{cohort_id}.backup-{backup_suffix}"
        moved_cohort = False
        moved_keys = False
        installed_cohort = False
        installed_keys = False
        try:
            if cohort_exists:
                os.replace(final_cohort, backup_cohort)
                moved_cohort = True
                os.replace(final_keys, backup_keys)
                moved_keys = True
            os.replace(staged_cohort, final_cohort)
            installed_cohort = True
            os.replace(staged_keys, final_keys)
            installed_keys = True
        except OSError:
            if installed_keys:
                shutil.rmtree(final_keys)
            if installed_cohort:
                shutil.rmtree(final_cohort)
            if moved_cohort:
                os.replace(backup_cohort, final_cohort)
            if moved_keys:
                os.replace(backup_keys, final_keys)
            raise
        if moved_cohort:
            shutil.rmtree(backup_cohort)
        if moved_keys:
            shutil.rmtree(backup_keys)

        if os.name == "posix":
            os.chmod(final_cohort, 0o700)
            os.chmod(final_cohort / "students", 0o700)
            for student in student_ids:
                os.chmod(final_cohort / "students" / student, 0o700)
            os.chmod(final_keys, 0o700)
            for student in student_ids:
                os.chmod(final_keys / student, 0o700)
        return manifest
    finally:
        if staged_cohort.exists():
            shutil.rmtree(staged_cohort)
        if staged_keys.exists():
            shutil.rmtree(staged_keys)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--student-id", required=True, help="first student ID, for example student-001")
    parser.add_argument("--students", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--cohort-id", required=True)
    parser.add_argument("--output-root", type=Path, default=Path("datasets/cohorts"))
    parser.add_argument("--key-root", type=Path, default=Path("answer_key_generator/keys/cohorts"))
    parser.add_argument(
        "--overwrite-existing",
        action="store_true",
        help="replace the exact cohort and key directories after staging a complete replacement",
    )
    args = parser.parse_args()
    manifest = provision_cohort(
        args.student_id,
        args.cohort_id,
        args.seed,
        args.students,
        args.output_root,
        args.key_root,
        args.overwrite_existing,
    )
    print(
        f"Provisioned {manifest['student_count']} students, "
        f"{manifest['dataset_count']} datasets, {manifest['assessment_count']} assessments, "
        f"and {manifest['instructor_key_count']} instructor keys."
    )
    print(f"Manifest: {args.output_root / args.cohort_id / 'cohort-manifest.json'}")


if __name__ == "__main__":
    main()
