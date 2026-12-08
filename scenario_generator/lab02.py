"""Generate deterministic, individualized Lab 2 log-analysis scenarios."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import random
from pathlib import Path
from typing import Any


LAB_ID = "lab02"
LOG_SOURCE = "/var/log/lab/lab02/events.log"
REFERENCE_OUTPUTS = "02-Log-Analysis-and-Decoders/validation/verified-decoding-outputs.json"


def _event_ip(seed: int, sequence_index: int, sample_index: int) -> str:
    flat_index = sequence_index * 3 + sample_index
    return f"172.16.{(seed % 256 + flat_index // 254) % 256}.{1 + flat_index % 254}"


def _timestamp(sequence_index: int, sample_index: int, rng: random.Random) -> datetime:
    seconds = sequence_index * 100 + sample_index * 12 + rng.randrange(0, 8)
    return datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)


def _predecoder(timestamp: datetime, hostname: str, program_name: str) -> dict[str, str]:
    return {
        "timestamp": timestamp.strftime("%b %d %H:%M:%S"),
        "hostname": hostname,
        "program_name": program_name,
    }


def validate_scenario(scenario: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "scenario_id",
        "student_id",
        "lab_id",
        "provenance",
        "endpoint",
        "samples",
    }
    if not required.issubset(scenario):
        raise ValueError(f"Lab 2 scenario is missing fields: {sorted(required - scenario.keys())}")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported Lab 2 schema or lab ID")
    provenance = scenario["provenance"]
    if (
        not isinstance(provenance, dict)
        or provenance.get("dataset_type") != "synthetic_training_data"
        or provenance.get("generated_from_verified_wazuh_reference") is not True
        or provenance.get("expected_outputs_are_synthetic") is not True
        or provenance.get("reference_outputs") != REFERENCE_OUTPUTS
    ):
        raise ValueError("Lab 2 provenance must distinguish synthetic data from verified reference outputs")
    endpoint = scenario["endpoint"]
    if not isinstance(endpoint, dict) or not {"hostname", "ip_address"}.issubset(endpoint):
        raise ValueError("Lab 2 endpoint metadata is incomplete")
    try:
        endpoint_ip = ipaddress.IPv4Address(endpoint["ip_address"])
    except ipaddress.AddressValueError as exc:
        raise ValueError("Lab 2 endpoint IP must be IPv4") from exc
    if not endpoint_ip.is_private:
        raise ValueError("Lab 2 endpoint IP must be private")

    samples = scenario["samples"]
    sample_ids = {"linux-auth", "system-service", "systemd-service", "web-access", "custom-app", "custom-malformed"}
    if not isinstance(samples, list) or {item.get("sample_id") for item in samples if isinstance(item, dict)} != sample_ids:
        raise ValueError("Lab 2 requires six distinct representative sample logs")
    if len(samples) != len(sample_ids):
        raise ValueError("Lab 2 sample IDs must be unique")
    for sample in samples:
        if not isinstance(sample, dict) or not {
            "sample_id",
            "category",
            "log_source",
            "raw",
            "expected_decoding",
            "expected_decoder_matched",
        }.issubset(sample):
            raise ValueError("Lab 2 sample record is incomplete")
        if (
            sample["log_source"] != LOG_SOURCE
            or not isinstance(sample["raw"], str)
            or not sample["raw"]
            or not isinstance(sample["expected_decoding"], dict)
        ):
            raise ValueError("Lab 2 sample contains invalid source, raw log, or decoding output")
        decoding = sample["expected_decoding"]
        predecoder = decoding.get("predecoder")
        if (
            not isinstance(predecoder, dict)
            or not {"timestamp", "hostname", "program_name"}.issubset(predecoder)
            or predecoder["hostname"] != endpoint["hostname"]
            or not all(isinstance(predecoder[key], str) and predecoder[key] for key in ("timestamp", "hostname", "program_name"))
        ):
            raise ValueError("Lab 2 pre-decoding fields are incomplete or inconsistent")
        decoder = decoding.get("decoder")
        if sample["expected_decoder_matched"]:
            if not isinstance(decoder, dict) or not isinstance(decoder.get("name"), str) or not decoder["name"]:
                raise ValueError("matched Lab 2 sample must name its expected decoder")
        fields = decoding.get("fields")
        if not isinstance(fields, dict):
            raise ValueError("Lab 2 decoded fields must be an object")
        if sample["sample_id"] == "custom-malformed":
            if (
                sample["expected_decoder_matched"]
                or not isinstance(decoder, dict)
                or decoder.get("name") != "lm_lab02_custom_app"
                or fields
                or decoding.get("rule") is not None
            ):
                raise ValueError("malformed custom log must not match the complete custom decoder")
        elif not sample["expected_decoder_matched"] and decoder is not None:
            raise ValueError("unmatched Lab 2 sample cannot claim a decoder")
        if sample["sample_id"] in {"linux-auth", "web-access", "custom-app"}:
            try:
                ip = ipaddress.IPv4Address(fields["srcip"])
            except (KeyError, ipaddress.AddressValueError) as exc:
                raise ValueError("Lab 2 source IP field must be IPv4") from exc
            if not ip.is_private:
                raise ValueError("Lab 2 synthetic event IPs must be private")


def generate_scenario(
    student_id: str,
    rng: random.Random,
    sequence_index: int = 0,
    seed: int = 0,
) -> dict[str, Any]:
    from scenario_generator.generator import _validate_id

    _validate_id(student_id, "student_id")
    if sequence_index < 0:
        raise ValueError("sequence_index must not be negative")

    suffix = f"{rng.getrandbits(40):010x}"
    student_hash = hashlib.sha256(student_id.encode("utf-8")).hexdigest()[:7]
    hostname = f"lm-l2-{sequence_index:04d}-{suffix[:5]}"
    host_ip = f"10.{seed % 256}.{sequence_index // 252}.{2 + sequence_index % 252}"
    username = f"user-{sequence_index:04d}-{suffix[:7]}"
    app_name = f"app-{sequence_index:04d}-{suffix[3:]}"
    action = f"{rng.choice(('login', 'password_reset', 'token_refresh'))}-{sequence_index:04d}-{suffix[:4]}"
    status = f"{rng.choice(('failed', 'denied', 'success'))}-{sequence_index:04d}-{suffix[4:8]}"

    times = [_timestamp(sequence_index, index, rng) for index in range(6)]
    auth_ip = _event_ip(seed, sequence_index, 0)
    web_ip = _event_ip(seed, sequence_index, 1)
    app_ip = _event_ip(seed, sequence_index, 2)
    service_name = f"lab2-{suffix[:6]}.service"
    http_path = f"/account/{suffix[:6]}"
    timestamp = lambda value: value.strftime("%b %d %H:%M:%S")
    http_timestamp = times[3].strftime("%d/%b/%Y:%H:%M:%S +0000")

    def sample(
        sample_id: str,
        category: str,
        when: datetime,
        program_name: str,
        message: str,
        decoder: dict[str, str] | None,
        fields: dict[str, str],
        rule: dict[str, Any] | None,
        expected_match: bool = True,
    ) -> dict[str, Any]:
        predecoder = _predecoder(when, hostname, program_name)
        return {
            "sample_id": sample_id,
            "category": category,
            "log_source": LOG_SOURCE,
            "raw": f"{timestamp(when)} {hostname} {message}",
            "expected_decoding": {
                "provenance": "synthetic_expected_output_based_on_verified_reference",
                "predecoder": predecoder,
                "decoder": decoder,
                "fields": fields,
                "rule": rule,
            },
            "expected_decoder_matched": expected_match,
        }

    samples = [
        sample(
            "linux-auth",
            "linux_authentication",
            times[0],
            "sshd",
            f"sshd[1122]: Failed password for invalid user {username} from {auth_ip} port 52344 ssh2",
            {"name": "sshd", "parent": "sshd"},
            {"srcip": auth_ip, "srcuser": username},
            {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user"},
        ),
        sample(
            "system-service",
            "system_service",
            times[1],
            "sudo",
            f"sudo[1205]: {username} : TTY=pts/0 ; PWD=/home/{username} ; USER=root ; COMMAND=/usr/bin/systemctl restart ssh",
            {"name": "sudo", "parent": "sudo"},
            {
                "srcuser": username,
                "dstuser": "root",
                "tty": "pts/0",
                "pwd": f"/home/{username}",
                "command": "/usr/bin/systemctl restart ssh",
            },
            {"id": "5403", "level": 4, "description": "First time user executed sudo."},
        ),
        sample(
            "systemd-service",
            "system_service",
            times[2],
            "systemd",
            f"systemd[1]: Started {service_name}.",
            {"name": "systemd"},
            {},
            {"id": "40700", "level": 0, "description": "Systemd rules"},
        ),
        sample(
            "web-access",
            "web_server_access",
            times[3],
            "apache_access",
            (
                f"apache_access: {web_ip} - {username} [{http_timestamp}] "
                f"\"GET {http_path} HTTP/1.1\" 401 512 \"-\" \"curl/8.5.0\""
            ),
            {"name": "web-accesslog"},
            {"id": "401", "protocol": "GET", "srcip": web_ip, "url": http_path},
            {"id": "31101", "level": 5, "description": "Web server 400 error code."},
        ),
        sample(
            "custom-app",
            "custom_application",
            times[4],
            "lmapp",
            f"lmapp: user={username} srcip={app_ip} app={app_name} action={action} status={status}",
            {"name": "lm_lab02_custom_app_fields", "parent": "lm_lab02_custom_app"},
            {"srcuser": username, "srcip": app_ip, "app": app_name, "action": action, "status": status},
            {"id": "100210", "level": 3, "description": "Lab 2 custom application decoder verification."},
        ),
        sample(
            "custom-malformed",
            "negative_custom_application",
            times[5],
            "lmapp",
            f"lmapp: user={username} srcip={app_ip} app={app_name} action={action}",
            {"name": "lm_lab02_custom_app"},
            {},
            None,
            expected_match=False,
        ),
    ]

    scenario = {
        "schema_version": "1.0",
        "scenario_id": f"scn-lab02-{student_hash}-{suffix}",
        "student_id": student_id,
        "lab_id": LAB_ID,
        "provenance": {
            "dataset_type": "synthetic_training_data",
            "generated_from_verified_wazuh_reference": True,
            "expected_outputs_are_synthetic": True,
            "reference_outputs": REFERENCE_OUTPUTS,
            "wazuh_version": "4.14.11",
        },
        "endpoint": {"hostname": hostname, "ip_address": host_ip},
        "samples": samples,
    }
    validate_scenario(scenario)
    return scenario


def generate_batch(
    student_id: str,
    seed: int,
    number_of_students: int,
    output_dir: Path,
    answer_key_dir: Path | None = None,
) -> list[dict[str, Any]]:
    from scenario_generator.generator import _cohort_ids, _validate_id, _write_json
    from answer_key_generator.generate import build_assessment

    _validate_id(student_id, "student_id")
    ids = _cohort_ids(student_id, number_of_students)
    rng = random.Random(seed)
    keys_root = answer_key_dir or Path(__file__).resolve().parents[1] / "answer_key_generator" / "keys"
    scenarios: list[dict[str, Any]] = []
    for sequence_index, current_id in enumerate(ids):
        scenario = generate_scenario(current_id, rng, sequence_index, seed)
        questions, answer_key = build_assessment(scenario)
        student_dir = output_dir / current_id / LAB_ID
        key_dir = keys_root / current_id / LAB_ID
        student_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        _write_json(student_dir / "scenario.json", scenario)
        _write_json(student_dir / "questions.json", questions)
        _write_json(
            student_dir / "decoded-outputs.json",
            {
                "schema_version": "1.0",
                "student_id": current_id,
                "lab_id": LAB_ID,
                "scenario_id": scenario["scenario_id"],
                "provenance": "synthetic_expected_output_based_on_verified_reference",
                "samples": [
                    {"sample_id": item["sample_id"], "raw": item["raw"], **item["expected_decoding"]}
                    for item in scenario["samples"]
                ],
            },
        )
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
        _write_json(key_dir / "answer-key.json", answer_key)
        scenarios.append(scenario)
    return scenarios
