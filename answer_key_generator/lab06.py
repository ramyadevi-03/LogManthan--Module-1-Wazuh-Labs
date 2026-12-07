"""Build Lab 6 vulnerability questions and instructor answers."""

from __future__ import annotations

from typing import Any


def build_lab06_assessment(scenario: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    vulnerabilities = scenario["vulnerabilities"]
    software_count = len(scenario["software_inventory"])
    outcomes = scenario["remediation_outcomes"]
    questions = [
        {"id": "Q01", "type": "exact_text", "prompt": "What is the affected endpoint hostname?"},
        {"id": "Q02", "type": "exact_text", "prompt": "What is the affected endpoint agent ID?"},
        {"id": "Q03", "type": "exact_text", "prompt": "Which software package first appears with CVE-2023-38545?"},
        {"id": "Q04", "type": "exact_text", "prompt": "What is the installed version of that package?"},
        {"id": "Q05", "type": "exact_text", "prompt": "What package condition did the Amazon Linux scanner report for CVE-2023-38545?"},
        {"id": "Q06", "type": "numeric", "prompt": "What CVSS 3.1 score is associated with CVE-2023-38545?"},
        {"id": "Q07", "type": "exact_text", "prompt": "What is the severity for CVE-2023-38545?"},
        {"id": "Q08", "type": "exact_text", "prompt": "Which CVE identifier is assessed in this scenario?"},
        {"id": "Q09", "type": "numeric", "prompt": "How many affected software package records are listed?"},
        {"id": "Q10", "type": "numeric", "prompt": "How many vulnerability records are listed?"},
        {"id": "Q11", "type": "exact_text", "prompt": "What remediation is recommended for curl-minimal?"},
        {"id": "Q12", "type": "exact_text", "prompt": "What is the updated curl-minimal version after remediation?"},
        {"id": "Q13", "type": "numeric", "prompt": "How many vulnerability/package records are resolved?"},
        {"id": "Q14", "type": "numeric", "prompt": "How many vulnerability/package records remain unresolved?"},
        {"id": "Q15", "type": "exact_text", "prompt": "What is the difference between current vulnerability inventory and historical alert history?"},
    ]
    curl = next(item for item in vulnerabilities if item["package"] == "curl-minimal")
    answers = {
        "Q01": {"type": "exact_text", "answer": scenario["hostname"]},
        "Q02": {"type": "exact_text", "answer": scenario["agent_id"]},
        "Q03": {"type": "exact_text", "answer": curl["package"]},
        "Q04": {"type": "exact_text", "answer": curl["installed_version"]},
        "Q05": {"type": "exact_text", "answer": curl["scanner_condition"]},
        "Q06": {"type": "numeric", "answer": curl["cvss_score"]},
        "Q07": {"type": "exact_text", "answer": curl["severity"]},
        "Q08": {"type": "exact_text", "answer": "CVE-2023-38545"},
        "Q09": {"type": "numeric", "answer": software_count},
        "Q10": {"type": "numeric", "answer": len(vulnerabilities)},
        "Q11": {"type": "exact_text", "answer": curl["remediation"]},
        "Q12": {"type": "exact_text", "answer": "8.21.0-5.amzn2023.0.5"},
        "Q13": {"type": "numeric", "answer": outcomes["resolved_package_records"]},
        "Q14": {"type": "numeric", "answer": outcomes["remaining_package_records"]},
        "Q15": {"type": "exact_text", "answer": "Current inventory reflects the latest assessment state; alert history retains prior detection and remediation events."},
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
