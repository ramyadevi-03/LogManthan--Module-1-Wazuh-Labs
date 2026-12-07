"""Build Lab 2 questions and instructor-only answers from decoded sample records."""

from __future__ import annotations

from typing import Any


def build_lab02_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    samples = {sample["sample_id"]: sample for sample in scenario["samples"]}
    auth = samples["linux-auth"]["expected_decoding"]
    service = samples["system-service"]["expected_decoding"]
    systemd = samples["systemd-service"]
    web = samples["web-access"]["expected_decoding"]
    custom = samples["custom-app"]["expected_decoding"]
    options = [
        {"id": "A", "text": "sshd"},
        {"id": "B", "text": "sudo"},
        {"id": "C", "text": "web-accesslog"},
        {"id": "D", "text": "lm_lab02_custom_app_fields"},
    ]
    questions = [
        {
            "id": "Q01",
            "type": "multiple_choice",
            "prompt": "Which decoder processed the Linux authentication log?",
            "options": options,
        },
        {
            "id": "Q02",
            "type": "exact_text",
            "prompt": "What hostname did pre-decoding extract from the Linux authentication log?",
        },
        {
            "id": "Q03",
            "type": "exact_text",
            "prompt": "What source IP did Wazuh extract from the Linux authentication log?",
        },
        {
            "id": "Q04",
            "type": "exact_text",
            "prompt": "What source username did Wazuh extract from the system-service log?",
        },
        {
            "id": "Q05",
            "type": "exact_text",
            "prompt": "Which decoder processed the web access log?",
        },
        {
            "id": "Q06",
            "type": "numeric",
            "prompt": "What HTTP status code did the web decoder extract?",
        },
        {
            "id": "Q07",
            "type": "exact_text",
            "prompt": "What application name did the custom decoder extract?",
        },
        {
            "id": "Q08",
            "type": "exact_text",
            "prompt": "What action did the custom application record?",
        },
        {
            "id": "Q09",
            "type": "exact_text",
            "prompt": "What status did the custom application record?",
        },
        {
            "id": "Q10",
            "type": "exact_text",
            "prompt": "Which sample ID failed to match the complete custom application decoder?",
        },
        {
            "id": "Q11",
            "type": "exact_text",
            "prompt": "What timestamp did pre-decoding extract from the Linux authentication log?",
        },
        {
            "id": "Q12",
            "type": "exact_text",
            "prompt": "What program name did pre-decoding extract from the custom application log?",
        },
        {
            "id": "Q13",
            "type": "exact_text",
            "prompt": "What event message followed the syslog header in the systemd sample?",
        },
    ]
    answer_key = {
        "schema_version": "1.0",
        "student_id": scenario["student_id"],
        "lab_id": scenario["lab_id"],
        "scenario_id": scenario["scenario_id"],
        "answers": {
            "Q01": {"type": "multiple_choice", "answer": "A"},
            "Q02": {"type": "exact_text", "answer": auth["predecoder"]["hostname"]},
            "Q03": {"type": "exact_text", "answer": auth["fields"]["srcip"]},
            "Q04": {"type": "exact_text", "answer": service["fields"]["srcuser"]},
            "Q05": {"type": "exact_text", "answer": web["decoder"]["name"]},
            "Q06": {"type": "numeric", "answer": int(web["fields"]["id"])},
            "Q07": {"type": "exact_text", "answer": custom["fields"]["app"]},
            "Q08": {"type": "exact_text", "answer": custom["fields"]["action"]},
            "Q09": {"type": "exact_text", "answer": custom["fields"]["status"]},
            "Q10": {"type": "exact_text", "answer": "custom-malformed"},
            "Q11": {"type": "exact_text", "answer": auth["predecoder"]["timestamp"]},
            "Q12": {"type": "exact_text", "answer": custom["predecoder"]["program_name"]},
            "Q13": {"type": "exact_text", "answer": systemd["raw"].split("systemd[1]: ", 1)[1]},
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
