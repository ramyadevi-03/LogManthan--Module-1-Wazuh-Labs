"""Build student questions and a separate instructor key from scenario facts."""

from __future__ import annotations

from typing import Any


def build_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if scenario.get("lab_id") == "lab06":
        from answer_key_generator.lab06 import build_lab06_assessment

        return build_lab06_assessment(scenario)
    if scenario.get("lab_id") == "lab05":
        from answer_key_generator.lab05 import build_lab05_assessment

        return build_lab05_assessment(scenario)
    if scenario.get("lab_id") == "lab04":
        from answer_key_generator.lab04 import build_lab04_assessment

        return build_lab04_assessment(scenario)
    if scenario.get("lab_id") == "lab03":
        from answer_key_generator.lab03 import build_lab03_assessment

        return build_lab03_assessment(scenario)
    if scenario.get("lab_id") == "lab02":
        from answer_key_generator.lab02 import build_lab02_assessment

        return build_lab02_assessment(scenario)

    endpoints = scenario["endpoints"]
    disconnected = next(endpoint for endpoint in endpoints if endpoint["status"] == "disconnected")
    connected_count = sum(endpoint["status"] == "connected" for endpoint in endpoints)
    event = scenario["events"][0]
    origin = next(endpoint for endpoint in endpoints if endpoint["agent_id"] == event["originating_agent_id"])
    distractors = [item["hostname"] for item in endpoints if item["hostname"] != disconnected["hostname"]]
    options = [
        {"id": "A", "text": disconnected["hostname"]},
        {"id": "B", "text": distractors[0]},
        {"id": "C", "text": distractors[1]},
    ]
    questions = [
        {
            "id": "Q01",
            "type": "multiple_choice",
            "prompt": "Which endpoint is disconnected?",
            "options": options,
        },
        {
            "id": "Q02",
            "type": "exact_text",
            "prompt": "What is the IP address of the disconnected endpoint?",
        },
        {
            "id": "Q03",
            "type": "exact_text",
            "prompt": "What is the agent ID of the disconnected endpoint?",
        },
        {
            "id": "Q04",
            "type": "exact_text",
            "prompt": "What operating system is installed on the disconnected endpoint?",
        },
        {
            "id": "Q05",
            "type": "numeric",
            "prompt": "How many agents are connected?",
        },
        {
            "id": "Q06",
            "type": "exact_text",
            "prompt": "Which log source generated the collected event?",
        },
        {
            "id": "Q07",
            "type": "exact_text",
            "prompt": "What is the rule ID associated with the alert?",
        },
        {
            "id": "Q08",
            "type": "numeric",
            "prompt": "What is the alert severity level?",
        },
        {
            "id": "Q09",
            "type": "exact_text",
            "prompt": "Which endpoint originated the event?",
        },
    ]
    answer_key = {
        "schema_version": "1.0",
        "student_id": scenario["student_id"],
        "lab_id": scenario["lab_id"],
        "scenario_id": scenario["scenario_id"],
        "answers": {
            "Q01": {"type": "multiple_choice", "answer": "A"},
            "Q02": {"type": "exact_text", "answer": disconnected["ip_address"]},
            "Q03": {"type": "exact_text", "answer": disconnected["agent_id"]},
            "Q04": {
                "type": "exact_text",
                "answer": f"{disconnected['os']['name']} {disconnected['os']['version']}",
            },
            "Q05": {"type": "numeric", "answer": connected_count},
            "Q06": {"type": "exact_text", "answer": event["log_source"]},
            "Q07": {"type": "exact_text", "answer": event["alert"]["rule_id"]},
            "Q08": {"type": "numeric", "answer": event["alert"]["severity"]},
            "Q09": {"type": "exact_text", "answer": origin["hostname"]},
        },
    }
    return (
        {
            "schema_version": "1.0",
            "student_id": scenario["student_id"],
            "lab_id": scenario["lab_id"],
            "scenario_id": scenario["scenario_id"],
            "questions": questions,
        },
        answer_key,
    )
