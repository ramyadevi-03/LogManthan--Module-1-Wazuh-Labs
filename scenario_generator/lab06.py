"""Generate individualized, synthetic Lab 6 vulnerability scenarios."""

from __future__ import annotations

import json
import random
import re
import string
from pathlib import Path
from typing import Any


LAB_ID = "lab06"
AGENT_ID = "002"
HOSTNAME = "lab06-vulnerable-endpoint"
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

REFERENCE_CVES: tuple[dict[str, Any], ...] = (
    {
        "cve_id": "CVE-2023-38545",
        "package": "curl-minimal",
        "installed_version": "8.0.1-1.amzn2023.0.1",
        "fixed_version": "8.21.0-5.amzn2023.0.5",
        "cvss_version": "3.1",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "scanner_condition": "Package less than 8.3.0-1.amzn2023.0.2",
        "description": "Heap-based buffer overflow in curl SOCKS5 proxy handshake.",
        "remediation": "Upgrade curl-minimal to 8.21.0-5.amzn2023.0.5 or a distribution-fixed release.",
    },
    {
        "cve_id": "CVE-2023-38545",
        "package": "libcurl-minimal",
        "installed_version": "8.0.1-1.amzn2023.0.1",
        "fixed_version": "8.21.0-5.amzn2023.0.5",
        "cvss_version": "3.1",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "scanner_condition": "Package less than 8.3.0-1.amzn2023.0.2",
        "description": "Heap-based buffer overflow in libcurl SOCKS5 proxy handshake.",
        "remediation": "Upgrade libcurl-minimal to 8.21.0-5.amzn2023.0.5 or a distribution-fixed release.",
    },
)


def _read_live_references() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[1]
    references: dict[str, Any] = {}
    for phase in ("pre-remediation", "post-remediation"):
        name = "verified-pre-remediation-inventory.json" if phase == "pre-remediation" else "verified-post-remediation-inventory.json"
        path = root / "06-Vulnerability-Detection/validation" / name
        if not path.exists():
            raise RuntimeError(f"Lab 6 live reference capture is unavailable: {path}")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if data.get("capture_kind") != "lab06_live_inventory_and_vulnerability_status" or data.get("wazuh_version") != "4.14.11":
            raise ValueError(f"Lab 6 {phase} reference is not a verified Wazuh 4.14.11 capture")
        if data.get("agent_id") != AGENT_ID:
            raise ValueError(f"Lab 6 {phase} reference agent ID does not match {AGENT_ID}")
        target_records = [
            item
            for item in data.get("vulnerabilities", [])
            if item.get("vulnerability", {}).get("id") == "CVE-2023-38545"
        ]
        expected_versions = {
            "pre-remediation": "8.0.1-1.amzn2023.0.1",
            "post-remediation": "8.21.0-5.amzn2023.0.5",
        }
        expected_target_count = 2 if phase == "pre-remediation" else 0
        if (
            data.get("agent", {}).get("status") != "active"
            or len(target_records) != expected_target_count
            or data.get("package_count", 0) < 1
        ):
            raise ValueError(f"Lab 6 {phase} capture does not prove a stable native scan state")
        curl_records = [
            item
            for item in data.get("packages", [])
            if item.get("package", {}).get("name") == "curl-minimal"
        ]
        if not curl_records or curl_records[0]["package"].get("version") != expected_versions[phase]:
            raise ValueError(f"Lab 6 {phase} capture has an unexpected curl-minimal package version")
        references[phase] = {
            "capture_file": str(path.relative_to(root)).replace("\\", "/"),
            "captured_at": data["captured_at"],
            "agent_id": data["agent_id"],
            "agent_name": HOSTNAME,
            "package_count": data["package_count"],
            "native_vulnerability_count": data["vulnerability_count"],
            "target_cve_package_records": len(target_records),
            "curl_minimal_version": curl_records[0]["package"]["version"],
        }
    return references


def generate_scenario(student_id: str, rng: random.Random) -> dict[str, Any]:
    if not SAFE_ID.fullmatch(student_id):
        raise ValueError("student ID contains invalid characters")
    live = _read_live_references()
    student_tag = __import__("hashlib").sha256(student_id.encode("utf-8")).hexdigest()[:7]
    suffix = "".join(rng.choice(string.hexdigits.lower()[:16]) for _ in range(10))
    scenario_id = f"scn-lab06-{student_tag}-{suffix}"
    hostname = f"lm-vuln-{student_tag}-{suffix[:5]}"
    vulnerabilities = []
    for base in REFERENCE_CVES:
        item = dict(base)
        item["agent_id"] = AGENT_ID
        item["hostname"] = hostname
        item["detection_timestamp"] = f"2026-12-07T{rng.randint(10, 11):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}+00:00"
        item["status"] = "resolved"
        vulnerabilities.append(item)
    software_inventory = [
        {"package": item["package"], "installed_version": item["installed_version"], "architecture": "x86_64", "vendor": "Amazon Linux"}
        for item in REFERENCE_CVES
    ]
    remediated_inventory = [
        {
            "package": item["package"],
            "installed_version": item["fixed_version"] if item["package"] != "zlib" else item["installed_version"],
            "architecture": "x86_64",
            "vendor": "Amazon Linux",
        }
        for item in REFERENCE_CVES
    ]
    resolved = [item["cve_id"] for item in vulnerabilities]
    scenario = {
        "schema_version": "1.0",
        "student_id": student_id,
        "lab_id": LAB_ID,
        "scenario_id": scenario_id,
        "hostname": hostname,
        "agent_id": AGENT_ID,
        "provenance": {
            "dataset_type": "synthetic_training_data",
            "vulnerability_records_are_synthetic": True,
            "derived_from_native_reference_captures": True,
            "live_capture_status": "native_vulnerability_reconciliation_verified",
            "assessment_scope": "Two selected CVE-2023-38545 package records; student scenario data is synthetic.",
            "reference_captures": live,
            "reference_cves": [item["cve_id"] for item in REFERENCE_CVES],
        },
        "software_inventory": software_inventory,
        "remediated_inventory": remediated_inventory,
        "vulnerabilities": vulnerabilities,
        "remediation_outcomes": {
            "resolved_vulnerabilities": sorted(set(resolved)),
            "remaining_vulnerabilities": [],
            "resolved_package_records": len(vulnerabilities),
            "remaining_package_records": 0,
            "native_inventory_records_before": live["pre-remediation"]["native_vulnerability_count"],
            "native_inventory_records_after": live["post-remediation"]["native_vulnerability_count"],
        },
    }
    validate_scenario(scenario)
    return scenario


def validate_scenario(scenario: dict[str, Any]) -> None:
    required = {"schema_version", "student_id", "lab_id", "scenario_id", "hostname", "agent_id", "provenance", "software_inventory", "remediated_inventory", "vulnerabilities", "remediation_outcomes"}
    if not required.issubset(scenario):
        raise ValueError("Lab 6 scenario is missing required fields")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported Lab 6 scenario schema or lab ID")
    if not SAFE_ID.fullmatch(scenario["student_id"]) or not SAFE_ID.fullmatch(scenario["scenario_id"]):
        raise ValueError("invalid Lab 6 student or scenario ID")
    if scenario["agent_id"] != AGENT_ID:
        raise ValueError("Lab 6 scenario agent ID is inconsistent")
    provenance = scenario["provenance"]
    if provenance.get("dataset_type") != "synthetic_training_data" or provenance.get("vulnerability_records_are_synthetic") is not True:
        raise ValueError("Lab 6 vulnerability provenance is invalid")
    if provenance.get("live_capture_status") != "native_vulnerability_reconciliation_verified":
        raise ValueError("Lab 6 live vulnerability provenance is inconsistent")
    if provenance.get("reference_captures") != _read_live_references():
        raise ValueError("Lab 6 live reference provenance is inconsistent")
    vulnerabilities = scenario["vulnerabilities"]
    if len(vulnerabilities) != len(REFERENCE_CVES):
        raise ValueError("Lab 6 vulnerability count does not match verified references")
    for item in vulnerabilities:
        if item["cve_id"] != "CVE-2023-38545":
            raise ValueError("Lab 6 contains an unverified CVE")
        if not isinstance(item["cvss_score"], (int, float)) or not 0 <= item["cvss_score"] <= 10:
            raise ValueError("Lab 6 CVSS score is invalid")
    outcomes = scenario["remediation_outcomes"]
    if (
        outcomes["resolved_vulnerabilities"] != ["CVE-2023-38545"]
        or outcomes["remaining_vulnerabilities"] != []
        or outcomes["resolved_package_records"] != len(vulnerabilities)
        or outcomes["remaining_package_records"] != 0
        or outcomes["native_inventory_records_before"] != _read_live_references()["pre-remediation"]["native_vulnerability_count"]
        or outcomes["native_inventory_records_after"] != _read_live_references()["post-remediation"]["native_vulnerability_count"]
    ):
        raise ValueError("Lab 6 remediation outcomes do not match verified native captures")


def generate_batch(student_id: str, seed: int, number_of_students: int, output_dir: Path, answer_key_dir: Path | None = None) -> list[dict[str, Any]]:
    from answer_key_generator.generate import build_assessment
    from scenario_generator.generator import _cohort_ids, _validate_id, _write_json

    _validate_id(student_id, "student_id")
    ids = _cohort_ids(student_id, number_of_students)
    rng = random.Random(seed)
    keys_root = answer_key_dir or Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys"
    scenarios = []
    for current_id in ids:
        scenario = generate_scenario(current_id, rng)
        questions, key = build_assessment(scenario)
        student_dir = output_dir / current_id / LAB_ID
        key_dir = keys_root / current_id / LAB_ID
        student_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        _write_json(student_dir / "scenario.json", scenario)
        _write_json(student_dir / "questions.json", questions)
        _write_json(key_dir / "answer-key.json", key)
        _write_json(student_dir / "assessment-metadata.json", {
            "schema_version": "1.0",
            "student_id": current_id,
            "lab_id": LAB_ID,
            "scenario_id": scenario["scenario_id"],
            "question_count": len(questions["questions"]),
        })
        scenarios.append(scenario)
    return scenarios
