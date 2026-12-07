"""Build Lab 3 assessments from individualized, verified rule-result records."""

from __future__ import annotations

from typing import Any


def _events_by_sample(scenario: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        event["sample_id"]: event
        for session in scenario["sessions"]
        for event in session["events"]
    }


def build_lab03_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    events = _events_by_sample(scenario)
    ssh = events["builtin-ssh"]
    custom_failure = events["failed-auth"]
    access_denied = events["access-denied"]
    config_change = events["config-change"]
    routine = events["routine-health"]
    malformed = events["malformed-custom"]
    parent_only = events["parent-only"]
    threshold_sequence = next(
        session for session in scenario["sessions"] if session["session_id"] == "frequency-at-threshold"
    )
    threshold_alert_count = sum(
        event["expected_result"]["rule"]
        and event["expected_result"]["rule"]["id"] == scenario["frequency_rule"]["rule_id"]
        for event in threshold_sequence["events"]
    )
    decoder_options = ["sshd", "sudo", "web-accesslog", "lm_lab02_custom_app_fields"]
    ssh_decoder = ssh["expected_result"]["decoder"]["name"]
    ssh_decoder_option = next(
        chr(ord("A") + index) for index, option in enumerate(decoder_options) if option == ssh_decoder
    )
    questions = [
        {
            "id": "Q01",
            "type": "multiple_choice",
            "prompt": "Which decoder processed the Linux SSH authentication event?",
            "options": [
                {"id": chr(ord("A") + index), "text": option}
                for index, option in enumerate(decoder_options)
            ],
        },
        {
            "id": "Q02",
            "type": "numeric",
            "prompt": "What severity level did Wazuh assign to the SSH authentication rule?",
        },
        {
            "id": "Q03",
            "type": "exact_text",
            "prompt": "Which rule group identifies the SSH event as an authentication failure?",
        },
        {
            "id": "Q04",
            "type": "exact_text",
            "prompt": "Which decoder processed the complete custom application authentication event?",
        },
        {
            "id": "Q05",
            "type": "exact_text",
            "prompt": "What is the Lab 3 parent rule ID for recognized Lab 3 application events?",
        },
        {
            "id": "Q06",
            "type": "exact_text",
            "prompt": "What child rule ID matches denied access to the protected resource?",
        },
        {
            "id": "Q07",
            "type": "exact_text",
            "prompt": "What source IP was extracted from the denied-access event?",
        },
        {
            "id": "Q08",
            "type": "numeric",
            "prompt": "What severity level is assigned to the application configuration-change rule?",
        },
        {
            "id": "Q09",
            "type": "multiple_choice",
            "prompt": "Does the routine health-check rule generate a security alert?",
            "options": [
                {"id": "A", "text": "Yes, an alert is generated"},
                {"id": "B", "text": "No, the matched rule is level 0"},
            ],
        },
        {
            "id": "Q10",
            "type": "exact_text",
            "prompt": "Which sample ID contains the incomplete custom log that does not match the complete fields decoder?",
        },
        {
            "id": "Q11",
            "type": "numeric",
            "prompt": "How many events were submitted in the same-source frequency-threshold sequence?",
        },
        {
            "id": "Q12",
            "type": "numeric",
            "prompt": "What frequency threshold is configured for the Lab 3 correlation rule?",
        },
        {
            "id": "Q13",
            "type": "numeric",
            "prompt": "What timeframe, in seconds, is configured for the Lab 3 correlation rule?",
        },
        {
            "id": "Q14",
            "type": "exact_text",
            "prompt": "What source IP was used for every event in the same-source threshold sequence?",
        },
        {
            "id": "Q15",
            "type": "numeric",
            "prompt": "How many rule 100315 matches were actually observed in that threshold sequence?",
        },
    ]
    answers = {
        "Q01": {"type": "multiple_choice", "answer": ssh_decoder_option},
        "Q02": {"type": "numeric", "answer": ssh["expected_result"]["rule"]["level"]},
        "Q03": {
            "type": "exact_text",
            "answer": next(
                group
                for group in ssh["expected_result"]["rule"]["groups"]
                if group == "authentication_failed"
            ),
        },
        "Q04": {"type": "exact_text", "answer": custom_failure["expected_result"]["decoder"]["name"]},
        "Q05": {"type": "exact_text", "answer": parent_only["expected_result"]["rule"]["id"]},
        "Q06": {"type": "exact_text", "answer": access_denied["expected_result"]["rule"]["id"]},
        "Q07": {"type": "exact_text", "answer": access_denied["source_ip"]},
        "Q08": {"type": "numeric", "answer": config_change["expected_result"]["rule"]["level"]},
        "Q09": {"type": "multiple_choice", "answer": "B" if not routine["expected_result"]["alert_generated"] else "A"},
        "Q10": {"type": "exact_text", "answer": malformed["sample_id"]},
        "Q11": {"type": "numeric", "answer": len(threshold_sequence["events"])},
        "Q12": {"type": "numeric", "answer": scenario["frequency_rule"]["threshold"]},
        "Q13": {"type": "numeric", "answer": scenario["frequency_rule"]["timeframe_seconds"]},
        "Q14": {"type": "exact_text", "answer": threshold_sequence["events"][0]["source_ip"]},
        "Q15": {"type": "numeric", "answer": threshold_alert_count},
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
