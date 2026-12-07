"""Grade a student's JSON submission against their instructor-only answer key."""

from __future__ import annotations

import argparse
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any


def _safe_id(value: str, label: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise ValueError(f"invalid {label}")


def _matches(expected: Any, submitted: Any, answer_type: str) -> bool:
    if answer_type == "numeric":
        if isinstance(submitted, bool):
            return False
        try:
            number = Decimal(str(submitted).strip())
            expected_number = Decimal(str(expected).strip())
            return number.is_finite() and expected_number.is_finite() and number == expected_number
        except (InvalidOperation, TypeError, ValueError):
            return False
    return isinstance(submitted, str) and submitted.strip().casefold() == str(expected).strip().casefold()


def grade_submission(
    student_id: str,
    lab_id: str,
    submitted: dict[str, Any],
    key: dict[str, Any],
) -> dict[str, Any]:
    _safe_id(student_id, "student ID")
    _safe_id(lab_id, "lab ID")
    if key.get("student_id") != student_id or key.get("lab_id") != lab_id:
        raise ValueError("answer key does not belong to the requested student and lab")
    if not isinstance(submitted, dict):
        raise ValueError("submission must be a JSON object mapping question IDs to answers")
    expected_answers = key.get("answers")
    if not isinstance(expected_answers, dict) or not expected_answers:
        raise ValueError("answer key has no valid answers")
    results = []
    correct_count = 0
    for question_id, specification in expected_answers.items():
        present = question_id in submitted
        user_answer = submitted.get(question_id)
        correct = present and _matches(specification["answer"], user_answer, specification["type"])
        correct_count += int(correct)
        results.append(
            {
                "question_id": question_id,
                "status": "correct" if correct else ("incorrect" if present else "missing"),
                "submitted": user_answer if present else None,
            }
        )
    unknown_ids = sorted(str(item) for item in submitted.keys() - expected_answers.keys())
    score = round(100 * correct_count / len(expected_answers), 2)
    return {
        "schema_version": "1.0",
        "student_id": student_id,
        "lab_id": lab_id,
        "score": score,
        "correct": correct_count,
        "total": len(expected_answers),
        "results": results,
        "unknown_question_ids": unknown_ids,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--student-id", required=True)
    parser.add_argument("--lab-id", required=True)
    parser.add_argument("--answers", required=True, type=Path)
    parser.add_argument(
        "--key-root",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    _safe_id(args.student_id, "student ID")
    _safe_id(args.lab_id, "lab ID")
    key_path = args.key_root / args.student_id / args.lab_id / "answer-key.json"
    key = json.loads(key_path.read_text(encoding="utf-8-sig"))
    submission = json.loads(args.answers.read_text(encoding="utf-8-sig"))
    report = grade_submission(args.student_id, args.lab_id, submission, key)
    output = args.output or Path("grading/reports") / args.student_id / args.lab_id / "grading-report.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
