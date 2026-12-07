"""Generate deterministic, explicitly synthetic Lab 1-5 records."""

from __future__ import annotations

from datetime import datetime
import json
import ipaddress
import random
import re
import string
from pathlib import Path
from typing import Any


LAB_ID = "lab01"
RULE_ID = "5710"
SEVERITY = 5


def _validate_id(value: str, label: str) -> None:
    if not value or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise ValueError(f"{label} must be 1-64 letters, digits, dots, underscores, or hyphens")


def _cohort_ids(first_id: str, number_of_students: int) -> list[str]:
    if number_of_students < 1 or number_of_students > 10000:
        raise ValueError("number_of_students must be between 1 and 10000")
    match = re.fullmatch(r"(.*?)(\d+)", first_id)
    if not match:
        if number_of_students == 1:
            return [first_id]
        return [first_id] + [f"{first_id}-{index:02d}" for index in range(2, number_of_students + 1)]
    prefix, digits = match.groups()
    width = len(digits)
    start = int(digits)
    ids = [f"{prefix}{start + index:0{width}d}" for index in range(number_of_students)]
    if len(set(ids)) != number_of_students:
        raise ValueError("student ID range is not unique")
    return ids


def validate_scenario(scenario: dict[str, Any]) -> None:
    if scenario.get("lab_id") == "lab06":
        from scenario_generator.lab06 import validate_scenario as validate_lab06_scenario

        validate_lab06_scenario(scenario)
        return
    if scenario.get("lab_id") == "lab05":
        from scenario_generator.lab05 import validate_scenario as validate_lab05_scenario

        validate_lab05_scenario(scenario)
        return
    if scenario.get("lab_id") == "lab04":
        from scenario_generator.lab04 import validate_scenario as validate_lab04_scenario

        validate_lab04_scenario(scenario)
        return
    if scenario.get("lab_id") == "lab03":
        from scenario_generator.lab03 import validate_scenario as validate_lab03_scenario

        validate_lab03_scenario(scenario)
        return
    if scenario.get("lab_id") == "lab02":
        from scenario_generator.lab02 import validate_scenario as validate_lab02_scenario

        validate_lab02_scenario(scenario)
        return
    required = {"schema_version", "scenario_id", "student_id", "lab_id", "provenance", "endpoints", "events"}
    if not required.issubset(scenario):
        raise ValueError(f"scenario is missing fields: {sorted(required - scenario.keys())}")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported schema or lab ID")
    provenance = scenario["provenance"]
    if not isinstance(provenance, dict) or provenance.get("dataset_type") != "synthetic_training_data":
        raise ValueError("scenario provenance must identify synthetic training data")
    reference_capture = provenance.get("reference_capture")
    from_capture = provenance.get("generated_from_real_wazuh_capture")
    if not isinstance(from_capture, bool) or from_capture != (reference_capture is not None):
        raise ValueError("scenario provenance must accurately identify reference-capture usage")
    if reference_capture is not None:
        reference_fields = {
            "wazuh_version",
            "capture_timestamp",
            "source_agent_id",
            "source_agent_name",
            "log_source",
            "rule_id",
            "severity",
        }
        if not isinstance(reference_capture, dict) or not reference_fields.issubset(reference_capture):
            raise ValueError("reference capture metadata is incomplete")
        if (
            not all(isinstance(reference_capture[field], str) and reference_capture[field] for field in reference_fields - {"severity"})
            or not isinstance(reference_capture["rule_id"], str)
            or not re.fullmatch(r"\d+", reference_capture["rule_id"])
            or not isinstance(reference_capture["severity"], int)
            or isinstance(reference_capture["severity"], bool)
            or not 0 <= reference_capture["severity"] <= 15
        ):
            raise ValueError("reference capture metadata contains invalid values")
    endpoints = scenario["endpoints"]
    if not isinstance(endpoints, list) or len(endpoints) != 3:
        raise ValueError("Lab 1 requires exactly three endpoints")
    endpoint_fields = {"agent_id", "hostname", "ip_address", "status", "os", "log_sources"}
    for endpoint in endpoints:
        if not isinstance(endpoint, dict) or not endpoint_fields.issubset(endpoint):
            raise ValueError("endpoint record is incomplete")
        if not isinstance(endpoint["os"], dict):
            raise ValueError("endpoint OS information must be an object")
        if not isinstance(endpoint["log_sources"], list):
            raise ValueError("endpoint log sources must be a list")
        if endpoint["status"] not in {"connected", "disconnected"}:
            raise ValueError("invalid agent status")
        if not isinstance(endpoint["agent_id"], str) or not re.fullmatch(r"\d{3}", endpoint["agent_id"]):
            raise ValueError("agent IDs must be three-digit strings")
        try:
            address = ipaddress.IPv4Address(endpoint["ip_address"])
        except ipaddress.AddressValueError as exc:
            raise ValueError("endpoint IP address must be IPv4") from exc
        if not address.is_private:
            raise ValueError("endpoint IP addresses must be private")
        if not all(isinstance(endpoint["os"].get(field), str) for field in ("platform", "name", "version")):
            raise ValueError("endpoint OS information is incomplete")
        if not endpoint["log_sources"] or not all(isinstance(source, str) for source in endpoint["log_sources"]):
            raise ValueError("endpoint log sources are required")
    if len({item["agent_id"] for item in endpoints}) != len(endpoints):
        raise ValueError("agent IDs must be unique within a scenario")
    if len({item["hostname"] for item in endpoints}) != len(endpoints):
        raise ValueError("hostnames must be unique within a scenario")
    if len({item["ip_address"] for item in endpoints}) != len(endpoints):
        raise ValueError("endpoint IP addresses must be unique within a scenario")
    if sum(item["status"] == "disconnected" for item in endpoints) != 1:
        raise ValueError("Lab 1 requires exactly one disconnected endpoint")
    if not isinstance(scenario["events"], list) or len(scenario["events"]) != 1:
        raise ValueError("Lab 1 requires exactly one event")
    endpoint_ids = {item["agent_id"] for item in endpoints}
    for event in scenario["events"]:
        for field in ("event_id", "timestamp", "log_source", "originating_agent_id", "raw", "provenance", "alert"):
            if field not in event:
                raise ValueError(f"event missing {field}")
        if event["provenance"] != "synthetic_training_data":
            raise ValueError("event provenance must identify synthetic training data")
        if event["originating_agent_id"] not in endpoint_ids:
            raise ValueError("event origin must match a scenario endpoint")
        origin = next(item for item in endpoints if item["agent_id"] == event["originating_agent_id"])
        if event["log_source"] not in origin["log_sources"]:
            raise ValueError("event source must be configured on the originating endpoint")
        if not isinstance(event["alert"], dict):
            raise ValueError("event alert must be an object")
        alert = event["alert"]
        if (
            alert.get("provenance") != "synthetic_training_data"
            or not isinstance(alert.get("rule_id"), str)
            or not isinstance(alert.get("severity"), int)
            or isinstance(alert.get("severity"), bool)
            or not 0 <= alert["severity"] <= 15
        ):
            raise ValueError("invalid alert rule or severity")
        if reference_capture is not None and (
            alert["rule_id"] != reference_capture["rule_id"]
            or alert["severity"] != reference_capture["severity"]
            or event["log_source"] != reference_capture["log_source"]
        ):
            raise ValueError("scenario alert fields do not match the Wazuh reference capture")


def _reference_fields(reference_alert: dict[str, Any] | None) -> dict[str, Any] | None:
    if reference_alert is None:
        return None
    try:
        agent = reference_alert["agent"]
        rule = reference_alert["rule"]
        fields = {
            "wazuh_version": "4.14.11",
            "capture_timestamp": reference_alert["timestamp"],
            "source_agent_id": agent["id"],
            "source_agent_name": agent["name"],
            "log_source": reference_alert["location"],
            "rule_id": str(rule["id"]),
            "severity": rule["level"],
            "description": rule["description"],
            "full_log": reference_alert["full_log"],
        }
    except (KeyError, TypeError) as exc:
        raise ValueError("reference alert does not contain required Wazuh alert fields") from exc
    if (
        not all(isinstance(fields[key], str) and fields[key] for key in (
            "capture_timestamp", "source_agent_id", "source_agent_name", "log_source",
            "rule_id", "description", "full_log",
        ))
        or not re.fullmatch(r"\d+", fields["rule_id"])
        or not isinstance(fields["severity"], int)
        or isinstance(fields["severity"], bool)
        or not 0 <= fields["severity"] <= 15
        or fields["source_agent_name"] not in fields["full_log"]
    ):
        raise ValueError("reference alert contains invalid agent, source, rule, severity, or event data")
    try:
        captured_at = datetime.fromisoformat(fields["capture_timestamp"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("reference alert timestamp must be ISO 8601") from exc
    if captured_at.tzinfo is None:
        raise ValueError("reference alert timestamp must include a timezone")
    fields["capture_timestamp"] = captured_at.isoformat()
    return fields


def generate_scenario(
    student_id: str,
    lab_id: str,
    rng: random.Random,
    reference_alert: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _validate_id(student_id, "student_id")
    if lab_id == "lab06":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab06 import generate_scenario as generate_lab06_scenario

        return generate_lab06_scenario(student_id, rng)
    if lab_id == "lab05":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab05 import generate_scenario as generate_lab05_scenario

        return generate_lab05_scenario(student_id, rng)
    if lab_id == "lab04":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab04 import generate_scenario as generate_lab04_scenario

        return generate_lab04_scenario(student_id, rng)
    if lab_id == "lab03":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab03 import generate_scenario as generate_lab03_scenario

        return generate_lab03_scenario(student_id, rng)
    if lab_id == "lab02":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab02 import generate_scenario as generate_lab02_scenario

        return generate_lab02_scenario(student_id, rng)
    if lab_id != LAB_ID:
        raise ValueError(f"this generator supports only {LAB_ID}")
    reference = _reference_fields(reference_alert)

    suffix = "".join(rng.choice(string.hexdigits.lower()[:16]) for _ in range(10))
    if rng.choice((True, False)):
        subnet = f"10.{rng.randrange(256)}.{rng.randrange(256)}"
    else:
        subnet = f"172.{rng.randrange(16, 32)}.{rng.randrange(256)}"
    private_ips = [f"{subnet}.{host}" for host in rng.sample(range(2, 255), 3)]
    os_options = [
        ("Ubuntu", "22.04.5 LTS", "Linux"),
        ("Debian GNU/Linux", "12.8", "Linux"),
        ("Windows 11 Pro", "23H2", "Windows"),
        ("Rocky Linux", "9.5", "Linux"),
    ]
    hosts = [f"lm-{suffix[:5]}-{name}" for name in ("web", "db", "workstation")]
    statuses = ["connected", "connected", "disconnected"]
    rng.shuffle(statuses)
    agent_ids = rng.sample(range(1, 900), 3)
    event_endpoint_index = statuses.index("connected")
    endpoints: list[dict[str, Any]] = []
    for index in range(3):
        if index == event_endpoint_index:
            os_name, os_version, platform = rng.choice(os_options[:2])
        else:
            os_name, os_version, platform = rng.choice(os_options)
        endpoints.append(
            {
                "agent_id": f"{agent_ids[index]:03d}",
                "hostname": hosts[index],
                "ip_address": private_ips[index],
                "status": statuses[index],
                "os": {"platform": platform, "name": os_name, "version": os_version},
                "log_sources": ["/var/log/lab/auth.log"] if platform == "Linux" else ["Windows Security Event Channel"],
            }
        )
    event_endpoint = next(item for item in endpoints if item["status"] == "connected")
    event_timestamp = f"2026-12-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
    if reference is None:
        raw_event = "sshd: Failed password for invalid user labuser from 192.0.2.44 port 42424 ssh2"
        rule_id = RULE_ID
        severity = SEVERITY
        description = "sshd: Attempt to login using a non-existent user (training example)"
        log_source = event_endpoint["log_sources"][0]
    else:
        raw_event = reference["full_log"]
        log_timestamp = datetime.fromisoformat(event_timestamp.replace("Z", "+00:00")).strftime("%b %d %H:%M:%S")
        raw_event, count = re.subn(
            r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",
            log_timestamp,
            raw_event,
            count=1,
        )
        if count != 1:
            raise ValueError("reference alert full_log must begin with a syslog timestamp")
        raw_event = raw_event.replace(reference["source_agent_name"], event_endpoint["hostname"], 1)
        rule_id = reference["rule_id"]
        severity = reference["severity"]
        description = reference["description"]
        log_source = reference["log_source"]
    event = {
        "event_id": f"evt-{suffix}",
        "timestamp": event_timestamp,
        "log_source": log_source,
        "originating_agent_id": event_endpoint["agent_id"],
        "raw": raw_event,
        "provenance": "synthetic_training_data",
        "alert": {
            "rule_id": rule_id,
            "severity": severity,
            "description": description,
            "provenance": "synthetic_training_data",
        },
    }
    provenance: dict[str, Any] = {
        "dataset_type": "synthetic_training_data",
        "generated_from_real_wazuh_capture": reference is not None,
    }
    if reference is not None:
        provenance["reference_capture"] = {
            key: reference[key]
            for key in (
                "wazuh_version",
                "capture_timestamp",
                "source_agent_id",
                "source_agent_name",
                "log_source",
                "rule_id",
                "severity",
            )
        }
    scenario = {
        "schema_version": "1.0",
        "scenario_id": f"scn-{student_id}-{suffix}",
        "student_id": student_id,
        "lab_id": lab_id,
        "provenance": provenance,
        "endpoints": endpoints,
        "events": [event],
    }
    validate_scenario(scenario)
    return scenario


def generate_batch(
    student_id: str,
    lab_id: str,
    seed: int,
    number_of_students: int,
    output_dir: Path,
    answer_key_dir: Path | None = None,
    reference_alert: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    _validate_id(student_id, "student_id")
    _validate_id(lab_id, "lab_id")
    if lab_id == "lab06":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab06 import generate_batch as generate_lab06_batch

        return generate_lab06_batch(student_id, seed, number_of_students, output_dir, answer_key_dir)
    if lab_id == "lab05":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab05 import generate_batch as generate_lab05_batch

        return generate_lab05_batch(student_id, seed, number_of_students, output_dir, answer_key_dir)
    if lab_id == "lab04":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab04 import generate_batch as generate_lab04_batch

        return generate_lab04_batch(student_id, seed, number_of_students, output_dir, answer_key_dir)
    if lab_id == "lab03":
        if reference_alert is not None:
            raise ValueError("reference_alert is supported only for lab01")
        from scenario_generator.lab03 import generate_batch as generate_lab03_batch

        return generate_lab03_batch(student_id, seed, number_of_students, output_dir, answer_key_dir)
    if lab_id == "lab02":
        from scenario_generator.lab02 import generate_batch as generate_lab02_batch

        return generate_lab02_batch(student_id, seed, number_of_students, output_dir, answer_key_dir)
    if lab_id != LAB_ID:
        raise ValueError(f"this generator supports only {LAB_ID}")
    ids = _cohort_ids(student_id, number_of_students)
    rng = random.Random(seed)
    from answer_key_generator.generate import build_assessment

    keys_root = answer_key_dir or Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys"
    scenarios = []
    for current_id in ids:
        scenario = generate_scenario(current_id, lab_id, rng, reference_alert)
        questions, answer_key = build_assessment(scenario)
        student_dir = output_dir / current_id / lab_id
        key_dir = keys_root / current_id / lab_id
        student_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        _write_json(student_dir / "scenario.json", scenario)
        _write_json(student_dir / "questions.json", questions)
        _write_json(key_dir / "answer-key.json", answer_key)
        _write_json(
            student_dir / "assessment-metadata.json",
            {
                "schema_version": "1.0",
                "student_id": current_id,
                "lab_id": lab_id,
                "scenario_id": scenario["scenario_id"],
                "question_count": len(questions["questions"]),
                "answer_key_location": "instructor-only",
            },
        )
        scenarios.append(scenario)
    return scenarios


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
