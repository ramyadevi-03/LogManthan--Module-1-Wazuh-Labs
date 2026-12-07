"""Build Lab 5 questions from individualized SCA scenario results."""

from __future__ import annotations

from typing import Any


def build_lab05_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    initial = scenario["initial_assessment"]
    remediated = scenario["remediated_assessment"]
    failed = [check for check in initial["checks"] if check["result"] == "failed"]
    first_failed = failed[0]
    first_transition = next(
        transition for transition in scenario["transitions"] if transition["before"] == "failed"
    )
    any_check = next(check for check in initial["checks"] if check["condition"] == "any")
    none_check = next(check for check in initial["checks"] if check["condition"] == "none")
    score_gain = remediated["score"] - initial["score"]
    questions = [
        {"id": "Q01", "type": "exact_text", "prompt": "What is the custom SCA policy ID?"},
        {"id": "Q02", "type": "numeric", "prompt": "How many checks were evaluated in the initial assessment?"},
        {"id": "Q03", "type": "numeric", "prompt": "How many checks passed initially?"},
        {"id": "Q04", "type": "numeric", "prompt": "How many checks failed initially?"},
        {"id": "Q05", "type": "exact_text", "prompt": "What is the ID of the first failed check in the initial results?"},
        {"id": "Q06", "type": "numeric", "prompt": "What was the initial SCA score, as a percentage?"},
        {"id": "Q07", "type": "exact_text", "prompt": "What initial value was observed for the first failed check?"},
        {"id": "Q08", "type": "exact_text", "prompt": "What remediation is recommended for the first failed check?"},
        {"id": "Q09", "type": "numeric", "prompt": "How many checks transitioned from Failed to Passed?"},
        {"id": "Q10", "type": "numeric", "prompt": "What was the remediated SCA score, as a percentage?"},
        {"id": "Q11", "type": "numeric", "prompt": "How many checks remained unresolved after remediation?"},
        {"id": "Q12", "type": "numeric", "prompt": "By how many percentage points did the score improve?"},
        {"id": "Q13", "type": "exact_text", "prompt": "Which condition is used by the approved logging-destination check?"},
        {"id": "Q14", "type": "exact_text", "prompt": "Which configuration file is checked by the approved logging-destination check?"},
        {"id": "Q15", "type": "exact_text", "prompt": "Which condition is used by the debug-mode check?"},
    ]
    answers = {
        "Q01": {"type": "exact_text", "answer": scenario["policy_id"]},
        "Q02": {"type": "numeric", "answer": initial["check_counts"]["total"]},
        "Q03": {"type": "numeric", "answer": initial["check_counts"]["passed"]},
        "Q04": {"type": "numeric", "answer": initial["check_counts"]["failed"]},
        "Q05": {"type": "exact_text", "answer": first_failed["id"]},
        "Q06": {"type": "numeric", "answer": initial["score"]},
        "Q07": {"type": "exact_text", "answer": str(first_failed["observed_value"])},
        "Q08": {"type": "exact_text", "answer": first_failed["remediation"]},
        "Q09": {"type": "numeric", "answer": len(scenario["transitions"])},
        "Q10": {"type": "numeric", "answer": remediated["score"]},
        "Q11": {"type": "numeric", "answer": remediated["check_counts"]["failed"]},
        "Q12": {"type": "numeric", "answer": score_gain},
        "Q13": {"type": "exact_text", "answer": any_check["condition"]},
        "Q14": {"type": "exact_text", "answer": any_check["file"]},
        "Q15": {"type": "exact_text", "answer": none_check["condition"]},
    }
    return (
        {
            "schema_version": "1.0",
            "student_id": scenario["student_id"],
            "lab_id": scenario["lab_id"],
            "scenario_id": scenario["scenario_id"],
            "questions": questions,
        },
        {
            "schema_version": "1.0",
            "student_id": scenario["student_id"],
            "lab_id": scenario["lab_id"],
            "scenario_id": scenario["scenario_id"],
            "answers": answers,
        },
    )
