"""Generate individualized, synthetic Lab 5 SCA scenarios."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import random
from pathlib import Path
import re
import string
from typing import Any


LAB_ID = "lab05"
POLICY_ID = "logmanthan_lab05_sca_v1"
POLICY_NAME = "LogManthan Lab 5 Controlled Configuration Assessment"
LIVE_ROOT = "/opt/logmanthan-labs/lab05/live"
REFERENCE_INITIAL = Path(__file__).resolve().parents[1] / "05-Security-Configuration-Assessment/validation/verified-initial-assessment.json"
REFERENCE_REMEDIATED = Path(__file__).resolve().parents[1] / "05-Security-Configuration-Assessment/validation/verified-post-remediation-assessment.json"
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

CHECKS: tuple[dict[str, Any], ...] = (
    {
        "id": "105501",
        "title": "Training SSH: password authentication disabled",
        "condition": "all",
        "path": "ssh/sshd_config",
        "expression": r"^PasswordAuthentication\s+no$",
        "remediation": "Set PasswordAuthentication no in the Lab 5 training sshd_config fixture.",
        "secure_lines": ("PasswordAuthentication no",),
        "insecure_lines": ("PasswordAuthentication yes",),
    },
    {
        "id": "105502",
        "title": "Training SSH: root login disabled",
        "condition": "all",
        "path": "ssh/sshd_config",
        "expression": r"^PermitRootLogin\s+no$",
        "remediation": "Set PermitRootLogin no in the Lab 5 training sshd_config fixture.",
        "secure_lines": ("PermitRootLogin no",),
        "insecure_lines": ("PermitRootLogin yes",),
    },
    {
        "id": "105503",
        "title": "Training password policy: minimum length is at least 14",
        "condition": "all",
        "path": "auth/password-policy.conf",
        "expression": r"^MIN_PASSWORD_LENGTH=(\d+)$",
        "remediation": "Set MIN_PASSWORD_LENGTH=14 or higher in the Lab 5 training password-policy.conf fixture.",
        "secure_lines": ("MIN_PASSWORD_LENGTH=14",),
        "insecure_lines": ("MIN_PASSWORD_LENGTH=8",),
    },
    {
        "id": "105504",
        "title": "Training password policy: complexity enabled",
        "condition": "all",
        "path": "auth/password-policy.conf",
        "expression": r"^PASSWORD_COMPLEXITY=enabled$",
        "remediation": "Set PASSWORD_COMPLEXITY=enabled in the Lab 5 training password-policy.conf fixture.",
        "secure_lines": ("PASSWORD_COMPLEXITY=enabled",),
        "insecure_lines": ("PASSWORD_COMPLEXITY=disabled",),
    },
    {
        "id": "105505",
        "title": "Training application: debug mode disabled",
        "condition": "none",
        "path": "application/app.conf",
        "expression": r"^DEBUG_MODE=true$",
        "remediation": "Set DEBUG_MODE=false in the Lab 5 training app.conf fixture.",
        "secure_lines": ("DEBUG_MODE=false",),
        "insecure_lines": ("DEBUG_MODE=true",),
    },
    {
        "id": "105506",
        "title": "Training application: logging has an approved destination",
        "condition": "any",
        "path": "application/app.conf",
        "expression": r"^LOG_DESTINATION=(file|syslog)$",
        "remediation": "Set LOG_DESTINATION=file or LOG_DESTINATION=syslog in the Lab 5 training app.conf fixture.",
        "secure_lines": ("LOG_DESTINATION=file",),
        "insecure_lines": ("LOG_DESTINATION=disabled",),
    },
    {
        "id": "105507",
        "title": "Training web application: HTTPS and HSTS enforced",
        "condition": "all",
        "path": "application/app.conf",
        "expression": r"^(FORCE_HTTPS=true|HSTS=true)$",
        "remediation": "Set FORCE_HTTPS=true and HSTS=true in the Lab 5 training app.conf fixture.",
        "secure_lines": ("FORCE_HTTPS=true", "HSTS=true"),
        "insecure_lines": ("FORCE_HTTPS=false", "HSTS=false"),
    },
    {
        "id": "105508",
        "title": "Training account: default account disabled",
        "condition": "all",
        "path": "accounts/default-account.conf",
        "expression": r"^DEFAULT_ACCOUNT_ENABLED=false$",
        "remediation": "Set DEFAULT_ACCOUNT_ENABLED=false in the Lab 5 training default-account.conf fixture.",
        "secure_lines": ("DEFAULT_ACCOUNT_ENABLED=false",),
        "insecure_lines": ("DEFAULT_ACCOUNT_ENABLED=true",),
    },
    {
        "id": "105509",
        "title": "Training security: required configuration file exists",
        "condition": "all",
        "path": "security/required.conf",
        "expression": None,
        "remediation": "Restore the Lab 5 training fixture security/required.conf.",
        "secure_lines": (),
        "insecure_lines": (),
    },
    {
        "id": "105510",
        "title": "Training security: dedicated security directory exists",
        "condition": "all",
        "path": "security",
        "expression": None,
        "remediation": "Restore the Lab 5 training security directory.",
        "secure_lines": (),
        "insecure_lines": (),
    },
)


def _read_verified_reference() -> dict[str, Any]:
    references: dict[str, Any] = {}
    for phase, path in (("initial", REFERENCE_INITIAL), ("remediated", REFERENCE_REMEDIATED)):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except OSError as exc:
            raise RuntimeError(f"verified Lab 5 {phase} SCA capture is unavailable: {path}") from exc
        if (
            data.get("capture_kind") != "verified_wazuh_sca_api_results"
            or data.get("policy_id") != POLICY_ID
            or data.get("policy_name") != POLICY_NAME
            or data.get("agent_id") != "001"
            or data.get("wazuh_version") != "4.14.11"
        ):
            raise ValueError(f"Lab 5 {phase} reference is not an actual matching Wazuh 4.14.11 API capture")
        observed_ids = {str(check.get("id")) for check in data.get("checks", [])}
        if observed_ids != {check["id"] for check in CHECKS}:
            raise ValueError(f"Lab 5 {phase} reference check IDs do not match the repository policy")
        if data.get("score_validation", {}).get("matches") is not True:
            raise ValueError(f"Lab 5 {phase} reference has an unverified SCA score")
        references[phase] = {
            "capture_file": str(path.relative_to(Path(__file__).resolve().parents[1])).replace("\\", "/"),
            "captured_at": data["captured_at"],
            "policy_id": data["policy_id"],
            "check_ids": sorted(observed_ids),
            "score": data["summary"].get("score"),
        }
    return references


def _value(lines: list[str], key: str) -> str | None:
    for line in lines:
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1]
        match = re.fullmatch(rf"{re.escape(key)}\s+(.+)", line)
        if match:
            return match.group(1).strip()
    return None


def _evaluate(check: dict[str, Any], files: dict[str, str], directories: set[str]) -> dict[str, Any]:
    path = check["path"]
    if path == "security":
        matched = f"{LIVE_ROOT}/security" in directories
        observed: Any = "directory exists" if matched else "directory missing"
        rule_results = [matched]
    elif check["id"] == "105509":
        matched = f"{LIVE_ROOT}/{path}" in files
        observed = "file exists" if matched else "file missing"
        rule_results = [matched]
    else:
        content = files.get(f"{LIVE_ROOT}/{path}")
        observed = content
        if content is None:
            rule_results = [None]
        elif check["id"] == "105503":
            value = _value(content.splitlines(), "MIN_PASSWORD_LENGTH")
            rule_results = [int(value) >= 14 if value and value.isdigit() else False]
        elif check["id"] == "105506":
            destination = _value(content.splitlines(), "LOG_DESTINATION")
            rule_results = [destination == "file"]
            rule_results.append(destination == "syslog")
        elif check["id"] == "105507":
            rule_results = [
                _value(content.splitlines(), "FORCE_HTTPS") == "true",
                _value(content.splitlines(), "HSTS") == "true",
            ]
        elif check["id"] == "105505":
            rule_results = [_value(content.splitlines(), "DEBUG_MODE") == "true"]
        else:
            expression = re.compile(check["expression"])
            rule_results = [any(expression.search(line) for line in content.splitlines())]
            if check["id"] == "105501":
                rule_results = [_value(content.splitlines(), "PasswordAuthentication") == "no"]
            elif check["id"] == "105502":
                rule_results = [_value(content.splitlines(), "PermitRootLogin") == "no"]
            elif check["id"] == "105504":
                rule_results = [_value(content.splitlines(), "PASSWORD_COMPLEXITY") == "enabled"]
            elif check["id"] == "105508":
                rule_results = [_value(content.splitlines(), "DEFAULT_ACCOUNT_ENABLED") == "false"]

    condition = check["condition"]
    if any(result is None for result in rule_results):
        result = "not applicable"
    elif condition == "all":
        result = "passed" if all(rule_results) else "failed"
    elif condition == "any":
        result = "passed" if any(rule_results) else "failed"
    elif condition == "none":
        result = "passed" if not any(rule_results) else "failed"
    else:
        raise ValueError(f"unsupported SCA condition: {condition}")
    return {
        "id": check["id"],
        "title": check["title"],
        "condition": condition,
        "result": result,
        "file": f"{LIVE_ROOT}/{path}",
        "observed_value": observed,
        "remediation": check["remediation"],
    }


def _configuration(rng: random.Random, secure_checks: set[str], scenario_id: str) -> dict[str, str]:
    ssh_password = "no" if "105501" in secure_checks else "yes"
    ssh_root = "no" if "105502" in secure_checks else "yes"
    min_length = "14" if "105503" in secure_checks else "8"
    complexity = "enabled" if "105504" in secure_checks else "disabled"
    debug = "false" if "105505" in secure_checks else "true"
    log_destination = "file" if "105506" in secure_checks else "disabled"
    https = "true" if "105507" in secure_checks else "false"
    hsts = "true" if "105507" in secure_checks else "false"
    account = "false" if "105508" in secure_checks else "true"
    comment = f"# Synthetic scenario {scenario_id}; values are training data only."
    return {
        f"{LIVE_ROOT}/ssh/sshd_config": f"{comment}\nPasswordAuthentication {ssh_password}\nPermitRootLogin {ssh_root}\n",
        f"{LIVE_ROOT}/auth/password-policy.conf": f"{comment}\nMIN_PASSWORD_LENGTH={min_length}\nPASSWORD_COMPLEXITY={complexity}\n",
        f"{LIVE_ROOT}/application/app.conf": (
            f"{comment}\nDEBUG_MODE={debug}\nAPP_LOGGING={'true' if '105506' in secure_checks else 'false'}\n"
            f"LOG_DESTINATION={log_destination}\nFORCE_HTTPS={https}\nHSTS={hsts}\n"
        ),
        f"{LIVE_ROOT}/accounts/default-account.conf": f"{comment}\nDEFAULT_ACCOUNT_ENABLED={account}\n",
        f"{LIVE_ROOT}/security/required.conf": (
            f"{comment}\nSECURITY_CONTACT=soc-training@example.invalid\nPOLICY_VERSION=1\n"
        ),
    }


def _assessment(
    files: dict[str, str],
    provenance: str,
) -> dict[str, Any]:
    directories = {f"{LIVE_ROOT}/{name}" for name in ("ssh", "auth", "application", "accounts", "security")}
    checks = [_evaluate(check, files, directories) for check in CHECKS]
    counts = {
        "total": len(checks),
        "passed": sum(check["result"] == "passed" for check in checks),
        "failed": sum(check["result"] == "failed" for check in checks),
        "not_applicable": sum(check["result"] == "not applicable" for check in checks),
    }
    score = round(100 * counts["passed"] / counts["total"], 2)
    return {
        "policy_id": POLICY_ID,
        "policy_name": POLICY_NAME,
        "checks": checks,
        "check_counts": counts,
        "score": score,
        "score_formula": "passed checks / total checks * 100",
        "provenance": provenance,
    }


def generate_scenario(student_id: str, rng: random.Random) -> dict[str, Any]:
    if not SAFE_ID.fullmatch(student_id):
        raise ValueError("student ID contains invalid characters")
    reference = _read_verified_reference()
    suffix = "".join(rng.choice(string.hexdigits.lower()[:16]) for _ in range(10))
    student_tag = __import__("hashlib").sha256(student_id.encode("utf-8")).hexdigest()[:7]
    scenario_id = f"scn-lab05-{student_tag}-{suffix}"
    hostname = f"lm-sca-{student_tag}-{suffix[:5]}"
    secure_initial = set(rng.sample([check["id"] for check in CHECKS[:8]], rng.randint(1, 5)))
    initial_files = _configuration(rng, secure_initial, scenario_id)
    initial_assessment = _assessment(initial_files, "synthetic_student_assessment")
    remediation_actions = []
    secure_after = {check["id"] for check in CHECKS[:8]}
    remediated_files = _configuration(rng, secure_after, scenario_id)
    for before, after in zip(initial_assessment["checks"], _assessment(remediated_files, "synthetic_student_assessment")["checks"]):
        if before["result"] == "failed" and after["result"] == "passed":
            remediation_actions.append(
                {
                    "check_id": before["id"],
                    "action": before["remediation"],
                    "file": before["file"],
                    "from": before["result"],
                    "to": after["result"],
                }
            )
    remediated_assessment = _assessment(remediated_files, "synthetic_student_assessment")
    transitions = [
        {
            "check_id": before["id"],
            "title": before["title"],
            "before": before["result"],
            "after": after["result"],
        }
        for before, after in zip(initial_assessment["checks"], remediated_assessment["checks"])
        if before["result"] != after["result"]
    ]
    scenario = {
        "schema_version": "1.0",
        "student_id": student_id,
        "lab_id": LAB_ID,
        "scenario_id": scenario_id,
        "hostname": hostname,
        "policy_id": POLICY_ID,
        "policy_name": POLICY_NAME,
        "provenance": {
            "dataset_type": "synthetic_training_data",
            "assessment_results_are_synthetic": True,
            "generated_from_verified_wazuh_reference": True,
            "reference_captures": reference,
        },
        "configurations": {
            "initial": initial_files,
            "remediated": remediated_files,
        },
        "initial_assessment": initial_assessment,
        "remediation_actions": remediation_actions,
        "remediated_assessment": remediated_assessment,
        "transitions": transitions,
    }
    validate_scenario(scenario)
    return scenario


def validate_scenario(scenario: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "student_id",
        "lab_id",
        "scenario_id",
        "hostname",
        "policy_id",
        "policy_name",
        "provenance",
        "configurations",
        "initial_assessment",
        "remediation_actions",
        "remediated_assessment",
        "transitions",
    }
    if not required.issubset(scenario):
        raise ValueError(f"Lab 5 scenario is missing fields: {sorted(required - scenario.keys())}")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported Lab 5 scenario schema or lab ID")
    if not SAFE_ID.fullmatch(scenario["student_id"]) or not SAFE_ID.fullmatch(scenario["scenario_id"]):
        raise ValueError("invalid Lab 5 student or scenario ID")
    if scenario["policy_id"] != POLICY_ID or scenario["policy_name"] != POLICY_NAME:
        raise ValueError("Lab 5 scenario policy does not match the verified training policy")
    provenance = scenario["provenance"]
    if (
        provenance.get("dataset_type") != "synthetic_training_data"
        or provenance.get("assessment_results_are_synthetic") is not True
        or provenance.get("generated_from_verified_wazuh_reference") is not True
        or provenance.get("reference_captures") != _read_verified_reference()
    ):
        raise ValueError("Lab 5 synthetic assessment provenance is invalid")
    if not isinstance(scenario["hostname"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", scenario["hostname"]):
        raise ValueError("invalid Lab 5 hostname")
    configurations = scenario["configurations"]
    if set(configurations) != {"initial", "remediated"}:
        raise ValueError("Lab 5 requires initial and remediated configuration states")
    expected_paths = {
        f"{LIVE_ROOT}/{check['path']}"
        for check in CHECKS
        if check["path"] not in {"security"}
    }
    for phase, files in configurations.items():
        if not isinstance(files, dict) or set(files) != expected_paths:
            raise ValueError(f"Lab 5 {phase} configuration files do not match policy inputs")
        if not all(isinstance(value, str) for value in files.values()):
            raise ValueError(f"Lab 5 {phase} configuration values must be text")
    actual_initial = _assessment(configurations["initial"], "synthetic_student_assessment")
    actual_remediated = _assessment(configurations["remediated"], "synthetic_student_assessment")
    for phase, actual in (("initial_assessment", actual_initial), ("remediated_assessment", actual_remediated)):
        supplied = scenario[phase]
        if (
            supplied.get("policy_id") != POLICY_ID
            or supplied.get("checks") != actual["checks"]
            or supplied.get("check_counts") != actual["check_counts"]
            or supplied.get("score") != actual["score"]
        ):
            raise ValueError(f"Lab 5 {phase} results are inconsistent with configuration values")
    if actual_remediated["check_counts"]["failed"] != 0:
        raise ValueError("Lab 5 remediation must resolve all configuration checks")
    if actual_initial["check_counts"]["failed"] < 1:
        raise ValueError("Lab 5 initial configuration must include at least one failure")
    expected_transitions = [
        {
            "check_id": before["id"],
            "title": before["title"],
            "before": before["result"],
            "after": after["result"],
        }
        for before, after in zip(actual_initial["checks"], actual_remediated["checks"])
        if before["result"] != after["result"]
    ]
    if scenario["transitions"] != expected_transitions:
        raise ValueError("Lab 5 transition list does not match the two assessments")
    expected_actions = [
        action
        for action in scenario["remediation_actions"]
        if action.get("from") == "failed" and action.get("to") == "passed"
    ]
    if len(expected_actions) != actual_initial["check_counts"]["failed"]:
        raise ValueError("Lab 5 remediation actions must correspond to every failed initial check")
    if actual_initial["score"] != round(
        100 * actual_initial["check_counts"]["passed"] / actual_initial["check_counts"]["total"], 2
    ):
        raise ValueError("Lab 5 initial assessment score is incorrect")
    if actual_remediated["score"] != round(
        100 * actual_remediated["check_counts"]["passed"] / actual_remediated["check_counts"]["total"], 2
    ):
        raise ValueError("Lab 5 remediated assessment score is incorrect")


def generate_batch(
    student_id: str,
    seed: int,
    number_of_students: int,
    output_dir: Path,
    answer_key_dir: Path | None = None,
) -> list[dict[str, Any]]:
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
        _write_json(
            student_dir / "assessment-results.json",
            {
                "schema_version": "1.0",
                "student_id": current_id,
                "lab_id": LAB_ID,
                "scenario_id": scenario["scenario_id"],
                "provenance": "synthetic_training_data",
                "initial_assessment": scenario["initial_assessment"],
                "remediated_assessment": scenario["remediated_assessment"],
                "transitions": scenario["transitions"],
            },
        )
        _write_json(student_dir / "questions.json", questions)
        _write_json(
            student_dir / "assessment-metadata.json",
            {
                "schema_version": "1.0",
                "student_id": current_id,
                "lab_id": LAB_ID,
                "scenario_id": scenario["scenario_id"],
                "question_count": len(questions["questions"]),
                "answer_key_location": "instructor-only",
            },
        )
        _write_json(key_dir / "answer-key.json", key)
        scenarios.append(scenario)
    return scenarios
