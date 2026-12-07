"""Command-line entry point for synthetic Lab 1-5 scenario generation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from scenario_generator.generator import _cohort_ids, _validate_id, generate_batch


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--student-id", required=True, help="first student ID in the generated cohort")
    parser.add_argument("--lab-id", required=True)
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--students", required=True, type=int, dest="number_of_students")
    parser.add_argument("--output", type=Path, default=Path("datasets/generated"))
    parser.add_argument(
        "--overwrite-existing",
        action="store_true",
        help="allow replacement of existing student/lab packs and matching instructor keys",
    )
    parser.add_argument(
        "--answer-keys",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys",
        help="instructor-only destination; keep access restricted",
    )
    parser.add_argument(
        "--reference-alert",
        type=Path,
        help="optional Wazuh alert JSON used as a clearly labelled training reference",
    )
    args = parser.parse_args()
    _validate_id(args.student_id, "student_id")
    _validate_id(args.lab_id, "lab_id")
    student_ids = _cohort_ids(args.student_id, args.number_of_students)
    key_root = args.answer_keys or Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys"
    existing = [
        path
        for current_id in student_ids
        for path in (args.output / current_id / args.lab_id, key_root / current_id / args.lab_id)
        if path.exists() or path.is_symlink()
    ]
    if existing and not args.overwrite_existing:
        raise FileExistsError(
            "Student/lab output already exists; choose a new student ID or pass --overwrite-existing"
        )
    reference_alert = None
    if args.reference_alert is not None:
        reference_alert = json.loads(args.reference_alert.read_text(encoding="utf-8-sig"))
    scenarios = generate_batch(
        args.student_id,
        args.lab_id,
        args.seed,
        args.number_of_students,
        args.output,
        args.answer_keys,
        reference_alert,
    )
    print(f"Generated {len(scenarios)} scenarios in {args.output}")


if __name__ == "__main__":
    main()
