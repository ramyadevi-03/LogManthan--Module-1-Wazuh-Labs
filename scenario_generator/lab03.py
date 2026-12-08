"""Generate individualized Lab 3 rules-and-alerts scenarios."""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import random
from pathlib import Path
from typing import Any


LAB_ID = "lab03"
LOG_SOURCE = "/var/log/lab/lab03/events.log"
REFERENCE_OUTPUTS = "03-Rules-and-Alert-Generation/validation/verified-rule-testing-outputs.json"
FREQUENCY_RULE_ID = "100315"
FREQUENCY_THRESHOLD = 4
FREQUENCY_TIMEFRAME_SECONDS = 60
_REFERENCE_PATH = Path(__file__).resolve().parents[1] / REFERENCE_OUTPUTS
_PRIVATE_ADDRESS_COUNT = (1 << 24) - 2


def _literal_list(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    if not isinstance(value, str):
        return []
    try:
        parsed = ast.literal_eval(value)
    except (SyntaxError, ValueError):
        return []
    return [str(item) for item in parsed] if isinstance(parsed, (list, tuple)) else []


def _verified_reference() -> tuple[str, dict[str, dict[str, dict[str, Any]]]]:
    try:
        payload = json.loads(_REFERENCE_PATH.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise RuntimeError(f"verified Wazuh reference output is unavailable: {_REFERENCE_PATH}") from exc
    if (
        payload.get("capture_kind") != "native_wazuh_logtest_sessions"
        or not str(payload.get("wazuh_version", "")).startswith("Wazuh v4.14.11")
        or not isinstance(payload.get("sessions"), list)
    ):
        raise ValueError("Lab 3 reference output must be a native Wazuh 4.14.11 Logtest capture")
    sessions: dict[str, dict[str, dict[str, Any]]] = {}
    for session in payload["sessions"]:
        session_id = session.get("session_id")
        events = session.get("events")
        if not isinstance(session_id, str) or not isinstance(events, list):
            raise ValueError("verified Logtest session is incomplete")
        sessions[session_id] = {}
        for event in events:
            event_id = event.get("event_id")
            if not isinstance(event_id, str) or event_id in sessions[session_id]:
                raise ValueError(f"duplicate or missing event ID in verified session {session_id}")
            sessions[session_id][event_id] = event
    required = {
        "builtin-rules": {"builtin-ssh", "builtin-sudo", "builtin-systemd", "builtin-web"},
        "custom-event-types": {
            "failed-auth",
            "access-denied",
            "config-change",
            "routine-health",
            "parent-only",
            "malformed-custom",
        },
        "frequency-below-threshold": {"below-1", "below-2", "below-3"},
        "frequency-at-threshold": {"threshold-1", "threshold-2", "threshold-3", "threshold-4"},
        "frequency-different-sources": {"mixed-1", "mixed-2", "mixed-3", "mixed-4"},
        "frequency-outside-timeframe": {"outside-1", "outside-2", "outside-3", "outside-4"},
    }
    for session_id, event_ids in required.items():
        if not event_ids.issubset(sessions.get(session_id, {})):
            raise ValueError(f"verified Logtest reference is missing required session {session_id}")
    threshold_hits = [
        event
        for event in sessions["frequency-at-threshold"].values()
        if event.get("rule") and str(event["rule"].get("id")) == FREQUENCY_RULE_ID
    ]
    if len(threshold_hits) != 1 or threshold_hits[0]["event_id"] != "threshold-4":
        raise ValueError("verified reference must show one rule 100315 match on the fourth same-source event")
    for session_id in (
        "frequency-below-threshold",
        "frequency-different-sources",
        "frequency-outside-timeframe",
    ):
        if any(
            event.get("rule") and str(event["rule"].get("id")) == FREQUENCY_RULE_ID
            for event in sessions[session_id].values()
        ):
            raise ValueError(f"verified reference unexpectedly contains rule 100315 in {session_id}")
    return payload["wazuh_version"], sessions


def _private_ip(seed: int, sequence_index: int, slot: int) -> str:
    offset = (seed % _PRIVATE_ADDRESS_COUNT + sequence_index * 16 + slot) % _PRIVATE_ADDRESS_COUNT + 1
    return str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("10.0.0.0")) + offset))


def _rule_result(reference: dict[str, Any] | None) -> dict[str, Any] | None:
    if reference is None:
        return None
    groups = _literal_list(reference.get("groups", "[]"))
    compliance = {
        field: _literal_list(reference[field])
        for field in ("gdpr", "gpg13", "hipaa", "mitre.id", "mitre.tactic", "mitre.technique", "nist_800_53", "pci_dss", "tsc")
        if reference.get(field) is not None
    }
    return {
        "id": str(reference["id"]),
        "level": int(reference["level"]),
        "description": reference.get("description"),
        "groups": groups,
        "compliance": compliance,
    }


def _make_event(
    *,
    event_id: str,
    sample_id: str,
    event_type: str,
    sequence_id: str,
    when: datetime,
    hostname: str,
    program_name: str,
    message: str,
    source_ip: str | None,
    username: str | None,
    app_name: str | None,
    action: str | None,
    status: str | None,
    reference: dict[str, Any],
    decoded_fields: dict[str, str],
    delay_before_seconds: int = 0,
) -> dict[str, Any]:
    actual_decoder = reference.get("decoder")
    if not isinstance(actual_decoder, dict):
        raise ValueError(f"verified output for {sample_id} has no decoder object")
    decoder = {"name": actual_decoder["name"]}
    if actual_decoder.get("parent") is not None:
        decoder["parent"] = actual_decoder["parent"]
    decoder.update(decoded_fields)
    predecoder = {
        "timestamp": when.strftime("%b %d %H:%M:%S"),
        "hostname": hostname,
        "program_name": program_name,
    }
    return {
        "event_id": event_id,
        "sample_id": sample_id,
        "event_type": event_type,
        "sequence_id": sequence_id,
        "timestamp": when.isoformat(),
        "log_source": LOG_SOURCE,
        "source_ip": source_ip,
        "username": username,
        "application": app_name,
        "action": action,
        "status": status,
        "delay_before_seconds": delay_before_seconds,
        "raw": f"{predecoder['timestamp']} {hostname} {message}",
        "expected_result": {
            "provenance": "synthetic_expected_output_based_on_verified_reference",
            "predecoder": predecoder,
            "decoder": decoder,
            "rule": _rule_result(reference.get("rule")),
            "alert_generated": bool(reference.get("alert_generated")),
        },
    }


def _expected_reference(
    sessions: dict[str, dict[str, dict[str, Any]]],
    session_id: str,
    event_id: str,
) -> dict[str, Any]:
    try:
        return sessions[session_id][event_id]
    except KeyError as exc:
        raise ValueError(f"verified Logtest output is missing {session_id}/{event_id}") from exc


def validate_scenario(scenario: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "scenario_id",
        "student_id",
        "lab_id",
        "hostname",
        "host_ip",
        "log_source",
        "provenance",
        "frequency_rule",
        "sessions",
    }
    if not required.issubset(scenario):
        raise ValueError(f"Lab 3 scenario is missing fields: {sorted(required - scenario.keys())}")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported Lab 3 schema or lab ID")
    provenance = scenario["provenance"]
    if (
        not isinstance(provenance, dict)
        or provenance.get("dataset_type") != "synthetic_training_data"
        or provenance.get("generated_from_verified_wazuh_reference") is not True
        or provenance.get("expected_outputs_are_synthetic") is not True
        or provenance.get("reference_outputs") != REFERENCE_OUTPUTS
        or provenance.get("wazuh_version") != "4.14.11"
    ):
        raise ValueError("Lab 3 provenance must distinguish synthetic records from verified Wazuh references")
    try:
        if not ipaddress.IPv4Address(scenario["host_ip"]).is_private:
            raise ValueError("Lab 3 endpoint IP must be private")
    except ipaddress.AddressValueError as exc:
        raise ValueError("Lab 3 endpoint IP must be IPv4") from exc
    frequency = scenario["frequency_rule"]
    if (
        frequency.get("rule_id") != FREQUENCY_RULE_ID
        or frequency.get("threshold") != FREQUENCY_THRESHOLD
        or frequency.get("timeframe_seconds") != FREQUENCY_TIMEFRAME_SECONDS
        or frequency.get("same_source_field") != "srcip"
    ):
        raise ValueError("Lab 3 frequency configuration is inconsistent with its verified rule")

    sessions = scenario["sessions"]
    required_sessions = {
        "builtin-rules",
        "custom-event-types",
        "frequency-below-threshold",
        "frequency-at-threshold",
        "frequency-different-sources",
        "frequency-outside-timeframe",
    }
    if not isinstance(sessions, list) or {item.get("session_id") for item in sessions if isinstance(item, dict)} != required_sessions:
        raise ValueError("Lab 3 requires all built-in, custom, and frequency test sessions")
    event_ids: set[str] = set()
    timestamps: set[str] = set()
    event_map: dict[str, dict[str, Any]] = {}
    for session in sessions:
        events = session.get("events")
        if not isinstance(events, list) or not events:
            raise ValueError("Lab 3 sessions must contain events")
        for event in events:
            fields = {
                "event_id",
                "sample_id",
                "event_type",
                "sequence_id",
                "timestamp",
                "log_source",
                "source_ip",
                "raw",
                "expected_result",
            }
            if not isinstance(event, dict) or not fields.issubset(event):
                raise ValueError("Lab 3 event record is incomplete")
            if event["event_id"] in event_ids:
                raise ValueError("Lab 3 event IDs must be unique within a scenario")
            event_ids.add(event["event_id"])
            if event["timestamp"] in timestamps:
                raise ValueError("Lab 3 event timestamps must be unique within a scenario")
            timestamps.add(event["timestamp"])
            if event["log_source"] != LOG_SOURCE or not isinstance(event["raw"], str) or not event["raw"]:
                raise ValueError("Lab 3 event source or raw log is invalid")
            if event["source_ip"] is not None:
                try:
                    if not ipaddress.IPv4Address(event["source_ip"]).is_private:
                        raise ValueError("Lab 3 source IP must be private")
                except ipaddress.AddressValueError as exc:
                    raise ValueError("Lab 3 source IP must be IPv4") from exc
            if not isinstance(event["expected_result"], dict) or event["expected_result"].get(
                "provenance"
            ) != "synthetic_expected_output_based_on_verified_reference":
                raise ValueError("Lab 3 expected outputs must be labelled synthetic")
            if not isinstance(event["expected_result"].get("predecoder"), dict):
                raise ValueError("Lab 3 event must include pre-decoding output")
            decoder = event["expected_result"].get("decoder")
            if not isinstance(decoder, dict) or not decoder.get("name"):
                raise ValueError("Lab 3 event must include the actual reference decoder name")
            if not isinstance(event["expected_result"].get("alert_generated"), bool):
                raise ValueError("Lab 3 alert outcome must be boolean")
            event_map[event["sample_id"]] = event

    malformed = event_map.get("malformed-custom")
    if (
        malformed is None
        or malformed["expected_result"]["decoder"]["name"] != "lm_lab02_custom_app"
        or malformed["expected_result"]["rule"] is not None
        or malformed["expected_result"]["alert_generated"]
    ):
        raise ValueError("malformed custom log must stop at the parent decoder without a rule alert")
    threshold_events = next(item for item in sessions if item["session_id"] == "frequency-at-threshold")["events"]
    threshold_hits = [
        event
        for event in threshold_events
        if event["expected_result"]["rule"] and event["expected_result"]["rule"]["id"] == FREQUENCY_RULE_ID
    ]
    if (
        len(threshold_events) != FREQUENCY_THRESHOLD
        or len(threshold_hits) != 1
        or frequency.get("verified_threshold_match_count") != len(threshold_hits)
    ):
        raise ValueError("verified frequency result must contain one correlation alert on the fourth event")
    outside_events = next(item for item in sessions if item["session_id"] == "frequency-outside-timeframe")["events"]
    if any(
        event["expected_result"]["rule"] and event["expected_result"]["rule"]["id"] == FREQUENCY_RULE_ID
        for event in outside_events
    ):
        raise ValueError("outside-timeframe sequence unexpectedly contains a frequency alert")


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
    version, references = _verified_reference()
    suffix = f"{rng.getrandbits(40):010x}"
    student_hash = hashlib.sha256(student_id.encode("utf-8")).hexdigest()[:7]
    hostname = f"lm-l3-{sequence_index:04d}-{suffix[:5]}"
    host_ip = _private_ip(seed, sequence_index, 15)
    username = f"analyst-{sequence_index:04d}-{suffix[:5]}"
    username2 = f"operator-{sequence_index:04d}-{suffix[5:]}"
    portal = f"lab03-portal-{suffix[3:]}"
    vault = f"lab03-vault-{suffix[2:]}"
    base = datetime(2026, 12, 4, tzinfo=timezone.utc) + timedelta(seconds=sequence_index * 1200)
    event_number = 0

    def event(
        sample_id: str,
        event_type: str,
        sequence_id: str,
        offset: int,
        program_name: str,
        message: str,
        source_ip: str | None,
        event_user: str | None,
        app_name: str | None,
        action: str | None,
        status: str | None,
        ref_session: str,
        ref_event: str,
        decoded_fields: dict[str, str],
        delay_before_seconds: int = 0,
    ) -> dict[str, Any]:
        nonlocal event_number
        event_number += 1
        return _make_event(
            event_id=f"evt-{student_hash}-{suffix}-{event_number:02d}",
            sample_id=sample_id,
            event_type=event_type,
            sequence_id=sequence_id,
            when=base + timedelta(seconds=offset),
            hostname=hostname,
            program_name=program_name,
            message=message,
            source_ip=source_ip,
            username=event_user,
            app_name=app_name,
            action=action,
            status=status,
            reference=_expected_reference(references, ref_session, ref_event),
            decoded_fields=decoded_fields,
            delay_before_seconds=delay_before_seconds,
        )

    ssh_ip = _private_ip(seed, sequence_index, 0)
    web_ip = _private_ip(seed, sequence_index, 1)
    denied_ip = _private_ip(seed, sequence_index, 2)
    failure_ip = _private_ip(seed, sequence_index, 3)
    config_ip = _private_ip(seed, sequence_index, 4)
    routine_ip = _private_ip(seed, sequence_index, 5)
    parent_ip = _private_ip(seed, sequence_index, 6)
    below_ip = _private_ip(seed, sequence_index, 7)
    threshold_ip = _private_ip(seed, sequence_index, 8)
    mixed_ip_a = _private_ip(seed, sequence_index, 9)
    mixed_ip_b = _private_ip(seed, sequence_index, 10)
    outside_ip = _private_ip(seed, sequence_index, 11)

    builtin = [
        event(
            "builtin-ssh",
            "ssh_failed_password",
            "builtin-rules",
            0,
            "sshd",
            f"sshd[1122]: Failed password for invalid user {username} from {ssh_ip} port 52344 ssh2",
            ssh_ip,
            username,
            None,
            None,
            None,
            "builtin-rules",
            "builtin-ssh",
            {"srcip": ssh_ip, "srcuser": username},
        ),
        event(
            "builtin-sudo",
            "sudo_command",
            "builtin-rules",
            10,
            "sudo",
            f"sudo[1205]: {username} : TTY=pts/0 ; PWD=/home/{username} ; USER=root ; COMMAND=/usr/bin/systemctl restart ssh",
            None,
            username,
            None,
            None,
            None,
            "builtin-rules",
            "builtin-sudo",
            {
                "srcuser": username,
                "dstuser": "root",
                "tty": "pts/0",
                "pwd": f"/home/{username}",
                "command": "/usr/bin/systemctl restart ssh",
            },
        ),
        event(
            "builtin-systemd",
            "systemd_routine",
            "builtin-rules",
            20,
            "systemd",
            f"systemd[1]: Started lab03-{suffix[:6]}.service.",
            None,
            None,
            None,
            None,
            None,
            "builtin-rules",
            "builtin-systemd",
            {},
        ),
        event(
            "builtin-web",
            "web_access_401",
            "builtin-rules",
            30,
            "apache_access",
            (
                f"apache_access: {web_ip} - {username} "
                f"[{(base + timedelta(seconds=30)).strftime('%d/%b/%Y:%H:%M:%S +0000')}] "
                f"\"GET /account/{suffix[:6]} HTTP/1.1\" 401 512 \"-\" \"curl/8.5.0\""
            ),
            web_ip,
            username,
            "apache_access",
            "GET",
            "401",
            "builtin-rules",
            "builtin-web",
            {
                "id": "401",
                "protocol": "GET",
                "srcip": web_ip,
                "url": f"/account/{suffix[:6]}",
            },
        ),
    ]

    custom = [
        event(
            "failed-auth",
            "application_authentication_failed",
            "custom-event-types",
            60,
            "lmapp",
            f"lmapp: user={username} srcip={failure_ip} app={portal} action=login status=failed",
            failure_ip,
            username,
            portal,
            "login",
            "failed",
            "custom-event-types",
            "failed-auth",
            {"srcuser": username, "srcip": failure_ip, "app": portal, "action": "login", "status": "failed"},
        ),
        event(
            "access-denied",
            "application_access_denied",
            "custom-event-types",
            70,
            "lmapp",
            f"lmapp: user={username2} srcip={denied_ip} app={vault} action=access status=denied",
            denied_ip,
            username2,
            vault,
            "access",
            "denied",
            "custom-event-types",
            "access-denied",
            {"srcuser": username2, "srcip": denied_ip, "app": vault, "action": "access", "status": "denied"},
        ),
        event(
            "config-change",
            "application_config_change",
            "custom-event-types",
            80,
            "lmapp",
            f"lmapp: user={username2} srcip={config_ip} app={portal} action=config_change status=success",
            config_ip,
            username2,
            portal,
            "config_change",
            "success",
            "custom-event-types",
            "config-change",
            {"srcuser": username2, "srcip": config_ip, "app": portal, "action": "config_change", "status": "success"},
        ),
        event(
            "routine-health",
            "application_routine_health",
            "custom-event-types",
            90,
            "lmapp",
            f"lmapp: user=monitor-{sequence_index:04d} srcip={routine_ip} app={portal} action=health_check status=success",
            routine_ip,
            f"monitor-{sequence_index:04d}",
            portal,
            "health_check",
            "success",
            "custom-event-types",
            "routine-health",
            {
                "srcuser": f"monitor-{sequence_index:04d}",
                "srcip": routine_ip,
                "app": portal,
                "action": "health_check",
                "status": "success",
            },
        ),
        event(
            "parent-only",
            "application_other_action",
            "custom-event-types",
            100,
            "lmapp",
            f"lmapp: user={username2} srcip={parent_ip} app={portal} action=export status=success",
            parent_ip,
            username2,
            portal,
            "export",
            "success",
            "custom-event-types",
            "parent-only",
            {"srcuser": username2, "srcip": parent_ip, "app": portal, "action": "export", "status": "success"},
        ),
        event(
            "malformed-custom",
            "application_incomplete",
            "custom-event-types",
            110,
            "lmapp",
            f"lmapp: user={username} srcip={failure_ip} app={portal} action=login",
            failure_ip,
            username,
            portal,
            "login",
            None,
            "custom-event-types",
            "malformed-custom",
            {},
        ),
    ]

    below = [
        event(
            f"below-{index + 1}",
            "application_authentication_failed",
            "frequency-below-threshold",
            300 + index * 10,
            "lmapp",
            f"lmapp: user={username} srcip={below_ip} app={portal} action=login status=failed",
            below_ip,
            username,
            portal,
            "login",
            "failed",
            "frequency-below-threshold",
            f"below-{index + 1}",
            {"srcuser": username, "srcip": below_ip, "app": portal, "action": "login", "status": "failed"},
        )
        for index in range(3)
    ]
    threshold = [
        event(
            f"threshold-{index + 1}",
            "application_authentication_failed",
            "frequency-at-threshold",
            420 + index * 10,
            "lmapp",
            f"lmapp: user={username} srcip={threshold_ip} app={portal} action=login status=failed",
            threshold_ip,
            username,
            portal,
            "login",
            "failed",
            "frequency-at-threshold",
            f"threshold-{index + 1}",
            {"srcuser": username, "srcip": threshold_ip, "app": portal, "action": "login", "status": "failed"},
        )
        for index in range(4)
    ]
    mixed = [
        event(
            f"mixed-{index + 1}",
            "application_authentication_failed",
            "frequency-different-sources",
            600 + index * 10,
            "lmapp",
            f"lmapp: user={username if index % 2 == 0 else username2} "
            f"srcip={mixed_ip_a if index % 2 == 0 else mixed_ip_b} app={portal} action=login status=failed",
            mixed_ip_a if index % 2 == 0 else mixed_ip_b,
            username if index % 2 == 0 else username2,
            portal,
            "login",
            "failed",
            "frequency-different-sources",
            f"mixed-{index + 1}",
            {
                "srcuser": username if index % 2 == 0 else username2,
                "srcip": mixed_ip_a if index % 2 == 0 else mixed_ip_b,
                "app": portal,
                "action": "login",
                "status": "failed",
            },
        )
        for index in range(4)
    ]
    outside = [
        event(
            f"outside-{index + 1}",
            "application_authentication_failed",
            "frequency-outside-timeframe",
            780 + index * 45,
            "lmapp",
            f"lmapp: user={username} srcip={outside_ip} app={portal} action=login status=failed",
            outside_ip,
            username,
            portal,
            "login",
            "failed",
            "frequency-outside-timeframe",
            f"outside-{index + 1}",
            {"srcuser": username, "srcip": outside_ip, "app": portal, "action": "login", "status": "failed"},
            delay_before_seconds=0 if index == 0 else 21,
        )
        for index in range(4)
    ]
    threshold_match_count = sum(
        reference.get("rule") and str(reference["rule"].get("id")) == FREQUENCY_RULE_ID
        for reference in references["frequency-at-threshold"].values()
    )

    scenario = {
        "schema_version": "1.0",
        "scenario_id": f"scn-lab03-{student_hash}-{suffix}",
        "student_id": student_id,
        "lab_id": LAB_ID,
        "hostname": hostname,
        "host_ip": host_ip,
        "log_source": LOG_SOURCE,
        "provenance": {
            "dataset_type": "synthetic_training_data",
            "generated_from_verified_wazuh_reference": True,
            "expected_outputs_are_synthetic": True,
            "reference_outputs": REFERENCE_OUTPUTS,
            "wazuh_version": "4.14.11",
        },
        "frequency_rule": {
            "rule_id": FREQUENCY_RULE_ID,
            "threshold": FREQUENCY_THRESHOLD,
            "timeframe_seconds": FREQUENCY_TIMEFRAME_SECONDS,
            "same_source_field": "srcip",
            "verified_threshold_match_count": threshold_match_count,
        },
        "sessions": [
            {"session_id": "builtin-rules", "events": builtin},
            {"session_id": "custom-event-types", "events": custom},
            {"session_id": "frequency-below-threshold", "events": below},
            {"session_id": "frequency-at-threshold", "events": threshold},
            {"session_id": "frequency-different-sources", "events": mixed},
            {"session_id": "frequency-outside-timeframe", "events": outside},
        ],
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
        _write_json(
            student_dir / "decoded-outputs.json",
            {
                "schema_version": "1.0",
                "student_id": current_id,
                "lab_id": LAB_ID,
                "scenario_id": scenario["scenario_id"],
                "provenance": "synthetic_expected_output_based_on_verified_reference",
                "sessions": [
                    {
                        "session_id": session["session_id"],
                        "events": [
                            {
                                "event_id": event["event_id"],
                                "sample_id": event["sample_id"],
                                "raw": event["raw"],
                                **event["expected_result"],
                            }
                            for event in session["events"]
                        ],
                    }
                    for session in scenario["sessions"]
                ],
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
        _write_json(key_dir / "answer-key.json", answer_key)
        scenarios.append(scenario)
    return scenarios
