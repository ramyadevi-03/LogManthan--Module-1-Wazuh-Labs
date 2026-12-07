"""Build Lab 4 questions from the scenario's synthetic FIM records."""

from __future__ import annotations

from typing import Any


def build_lab04_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    files = {record["role"]: record for record in scenario["files"]}
    events = scenario["events"]
    creation_event = next(event for event in events if event["file_role"] == "created")
    modification_event = next(
        event for event in events if event["operation"] == "modify"
    )
    deletion_event = next(event for event in events if event["operation"] == "delete")
    permission_event = next(event for event in events if event["operation"] == "permissions")
    ownership_event = next(event for event in events if event["operation"] == "ownership")
    restart_event = next(event for event in events if event["file_role"] == "restart")
    modified_count = sum(event["syscheck_event"] == "modified" for event in events)

    questions = [
        {"id": "Q01", "type": "exact_text", "prompt": "Which file was created as the primary FIM creation example?"},
        {"id": "Q02", "type": "exact_text", "prompt": "What is the full path of the file whose contents were modified?"},
        {"id": "Q03", "type": "exact_text", "prompt": "What was the SHA-256 hash before the content modification?"},
        {"id": "Q04", "type": "exact_text", "prompt": "What was the SHA-256 hash after the content modification?"},
        {"id": "Q05", "type": "exact_text", "prompt": "Which file was deleted?"},
        {"id": "Q06", "type": "exact_text", "prompt": "Which file had its permissions changed?"},
        {"id": "Q07", "type": "exact_text", "prompt": "What were the file permissions before the change?"},
        {"id": "Q08", "type": "exact_text", "prompt": "What were the file permissions after the change?"},
        {"id": "Q09", "type": "numeric", "prompt": "How many modified events appear in the synthetic FIM alert dataset?"},
        {"id": "Q10", "type": "exact_text", "prompt": "Which Wazuh rule ID detected the file creation?"},
        {"id": "Q11", "type": "numeric", "prompt": "What severity level did Wazuh assign to the file-creation alert?"},
        {"id": "Q12", "type": "exact_text", "prompt": "Which Wazuh rule ID detected the content modification?"},
        {"id": "Q13", "type": "exact_text", "prompt": "What hostname is shown for the synthetic endpoint?"},
        {"id": "Q14", "type": "numeric", "prompt": "What UID was assigned after the ownership change?"},
        {"id": "Q15", "type": "exact_text", "prompt": "Which file was created after the agent restart?"},
    ]
    answers = {
        "Q01": {"type": "exact_text", "answer": files["created"]["file_name"]},
        "Q02": {"type": "exact_text", "answer": modification_event["path"]},
        "Q03": {"type": "exact_text", "answer": modification_event["before"]["sha256"]},
        "Q04": {"type": "exact_text", "answer": modification_event["after"]["sha256"]},
        "Q05": {"type": "exact_text", "answer": deletion_event["file_name"]},
        "Q06": {"type": "exact_text", "answer": permission_event["file_name"]},
        "Q07": {"type": "exact_text", "answer": permission_event["before"]["permissions"]},
        "Q08": {"type": "exact_text", "answer": permission_event["after"]["permissions"]},
        "Q09": {"type": "numeric", "answer": modified_count},
        "Q10": {"type": "exact_text", "answer": creation_event["expected_alert"]["rule"]["id"]},
        "Q11": {"type": "numeric", "answer": creation_event["expected_alert"]["rule"]["level"]},
        "Q12": {"type": "exact_text", "answer": modification_event["expected_alert"]["rule"]["id"]},
        "Q13": {"type": "exact_text", "answer": scenario["hostname"]},
        "Q14": {"type": "numeric", "answer": ownership_event["after"]["uid"]},
        "Q15": {"type": "exact_text", "answer": restart_event["file_name"]},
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
