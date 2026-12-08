"""Generate individualized, synthetic Lab 4 FIM scenarios."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import random
from pathlib import Path
import re
import string
import stat
from typing import Any


LAB_ID = "lab04"
MONITORED_PATH = "/opt/logmanthan-labs/lab04/monitored"
REFERENCE_FILE = "04-File-Integrity-Monitoring/validation/verified-fim-alerts.json"
_REFERENCE_PATH = Path(__file__).resolve().parents[1] / REFERENCE_FILE
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_OPERATIONS = {
    "create": "added",
    "modify": "modified",
    "delete": "deleted",
    "permissions": "modified",
    "ownership": "modified",
}


def _verified_reference() -> dict[str, Any]:
    try:
        payload = json.loads(_REFERENCE_PATH.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise RuntimeError(f"verified Wazuh FIM evidence is unavailable: {_REFERENCE_PATH}") from exc
    if (
        payload.get("capture_kind") != "verified_wazuh_fim_manager_and_indexer_alerts"
        or payload.get("wazuh_version") != "4.14.11"
        or payload.get("configuration", {}).get("real_time") is not True
        or payload.get("baseline", {}).get("completed_before_operations") is not True
    ):
        raise ValueError("Lab 4 reference must contain verified Wazuh 4.14.11 FIM evidence")
    manager = payload.get("manager_alerts")
    indexed = payload.get("indexed_alerts")
    if not isinstance(manager, list) or not isinstance(indexed, list) or not manager or not indexed:
        raise ValueError("verified FIM evidence must contain Manager and Indexer alerts")
    indexed_keys = {
        (
            alert.get("syscheck", {}).get("path"),
            alert.get("syscheck", {}).get("event"),
            alert.get("timestamp"),
            str(alert.get("rule", {}).get("id")),
        )
        for alert in indexed
    }
    if any(
        (
            alert.get("syscheck", {}).get("path"),
            alert.get("syscheck", {}).get("event"),
            alert.get("timestamp"),
            str(alert.get("rule", {}).get("id")),
        )
        not in indexed_keys
        for alert in manager
    ):
        raise ValueError("every Manager reference alert must also exist in the Indexer capture")

    reference_run = payload.get("run_id")
    if not isinstance(reference_run, str) or not reference_run:
        raise ValueError("verified FIM evidence is missing its run ID")
    roles = {
        "create": ("-created.txt", "added", None),
        "modify": ("-modify.txt", "modified", None),
        "delete": ("-delete.txt", "deleted", None),
        "permissions": ("-permissions.txt", "modified", "permission"),
        "ownership": ("-owner.txt", "modified", "uid"),
    }
    rules: dict[str, dict[str, Any]] = {}
    for role, (suffix, event_name, required_attribute) in roles.items():
        matching = [
            alert
            for alert in indexed
            if alert.get("syscheck", {}).get("path", "").endswith(suffix)
            and reference_run in alert.get("syscheck", {}).get("path", "")
            and alert.get("syscheck", {}).get("event") == event_name
            and (
                required_attribute is None
                or required_attribute
                in alert.get("syscheck", {}).get("changed_attributes", [])
            )
        ]
        if not matching:
            raise ValueError(f"verified Wazuh reference does not include {role} behavior")
        selected = matching[0]
        rule = selected.get("rule", {})
        decoder = selected.get("decoder", {})
        if (
            not str(rule.get("id", "")).isdigit()
            or not isinstance(rule.get("level"), int)
            or not isinstance(decoder.get("name"), str)
        ):
            raise ValueError(f"verified Wazuh reference has incomplete {role} rule data")
        rules[role] = {
            "syscheck_event": event_name,
            "rule": {
                "id": str(rule["id"]),
                "level": rule["level"],
                "description": rule.get("description"),
                "groups": rule.get("groups", []),
            },
            "decoder": {"name": decoder["name"]},
            "changed_attributes": selected.get("syscheck", {}).get("changed_attributes", []),
        }
    if rules["modify"]["rule"] != rules["permissions"]["rule"]:
        raise ValueError("verified content and permission changes must use the same observed rule")
    if rules["modify"]["rule"] != rules["ownership"]["rule"]:
        raise ValueError("verified content and ownership changes must use the same observed rule")
    return {
        "wazuh_version": payload["wazuh_version"],
        "captured_at": payload["captured_at"],
        "reference_file": REFERENCE_FILE,
        "rules": rules,
    }


def _permissions(mode: int) -> tuple[str, str]:
    return stat.filemode(mode)[1:], format(mode, "04o")


def _validate_state(state: dict[str, Any]) -> None:
    content = state.get("content")
    if not isinstance(content, str):
        raise ValueError("Lab 4 file states require text content")
    content_bytes = content.encode("utf-8")
    try:
        mode = int(state["permissions_octal"], 8)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Lab 4 file state has invalid octal permissions") from exc
    expected_permissions, _ = _permissions(mode)
    if (
        state.get("size_bytes") != len(content_bytes)
        or state.get("permissions") != expected_permissions
        or state.get("sha256") != hashlib.sha256(content_bytes).hexdigest()
        or state.get("sha1") != hashlib.sha1(content_bytes).hexdigest()
        or state.get("md5") != hashlib.md5(content_bytes).hexdigest()
        or not isinstance(state.get("uid"), int)
        or isinstance(state.get("uid"), bool)
        or not isinstance(state.get("gid"), int)
        or isinstance(state.get("gid"), bool)
    ):
        raise ValueError("Lab 4 file size, permissions, owner, or hashes do not match generated content")


def _state(content: str, mode: int = 0o644, uid: int = 0, gid: int = 0) -> dict[str, Any]:
    content_bytes = content.encode("utf-8")
    permission_text, permission_octal = _permissions(mode)
    return {
        "content": content,
        "size_bytes": len(content_bytes),
        "permissions": permission_text,
        "permissions_octal": permission_octal,
        "uid": uid,
        "gid": gid,
        "sha256": hashlib.sha256(content_bytes).hexdigest(),
        "sha1": hashlib.sha1(content_bytes).hexdigest(),
        "md5": hashlib.md5(content_bytes).hexdigest(),
    }


def _file_record(role: str, file_name: str, initial: dict[str, Any] | None, final: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "role": role,
        "file_name": file_name,
        "path": f"{MONITORED_PATH}/{file_name}",
        "initial_state": initial,
        "final_state": final,
    }


def _event(
    index: int,
    role: str,
    operation: str,
    file_name: str,
    when: datetime,
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
    reference: dict[str, Any],
) -> dict[str, Any]:
    rule_role = operation if operation in reference["rules"] else "modify"
    expected = reference["rules"][rule_role]
    return {
        "event_id": f"fim-{index:02d}",
        "sequence": index,
        "timestamp": when.isoformat(),
        "operation": operation,
        "file_role": role,
        "file_name": file_name,
        "path": f"{MONITORED_PATH}/{file_name}",
        "syscheck_event": expected["syscheck_event"],
        "before": before,
        "after": after,
        "expected_alert": {
            "decoder": expected["decoder"],
            "rule": expected["rule"],
            "changed_attributes": expected["changed_attributes"],
        },
        "provenance": "synthetic_training_data",
    }


def generate_scenario(student_id: str, rng: random.Random) -> dict[str, Any]:
    if not _SAFE_ID.fullmatch(student_id):
        raise ValueError("student ID contains invalid characters")
    reference = _verified_reference()
    student_hash = hashlib.sha256(student_id.encode("utf-8")).hexdigest()[:7]
    suffix = "".join(rng.choice(string.hexdigits.lower()[:16]) for _ in range(10))
    scenario_id = f"scn-lab04-{student_hash}-{suffix}"
    hostname = f"lm-fim-{student_hash}-{suffix[:5]}"
    file_names = {
        role: f"lab04-{suffix}-{role}.txt"
        for role in ("created", "modify", "delete", "permissions", "owner", "restart")
    }

    def content(role: str, revision: str) -> str:
        return (
            "# Synthetic Lab 4 configuration sample\n"
            f"student={student_id}\n"
            f"scenario={scenario_id}\n"
            f"role={role}\n"
            f"revision={revision}\n"
            f"token={''.join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(12))}\n"
        )

    created_state = _state(content("created", "initial"))
    modify_before = _state(content("modify", "before"))
    modify_after = _state(content("modify", "after"))
    deleted_state = _state(content("delete", "initial"), mode=0o600)
    permissions_before = _state(content("permissions", "initial"))
    permissions_after = _state(
        permissions_before["content"],
        mode=0o600,
        uid=permissions_before["uid"],
        gid=permissions_before["gid"],
    )
    owner_before = _state(content("owner", "initial"))
    owner_after = _state(
        owner_before["content"],
        mode=0o644,
        uid=65534,
        gid=65534,
    )
    restart_state = _state(content("restart", "after-restart"))

    base_time = datetime(2026, 12, 4, tzinfo=timezone.utc) + timedelta(seconds=rng.randrange(0, 86400))
    event_specs = [
        ("created", "create", created_state, None),
        ("modify", "create", modify_before, None),
        ("modify", "modify", modify_after, modify_before),
        ("delete", "create", deleted_state, None),
        ("delete", "delete", None, deleted_state),
        ("permissions", "create", permissions_before, None),
        ("permissions", "permissions", permissions_after, permissions_before),
        ("owner", "create", owner_before, None),
        ("owner", "ownership", owner_after, owner_before),
        ("restart", "create", restart_state, None),
    ]
    events: list[dict[str, Any]] = []
    for index, (role, operation, after, before) in enumerate(event_specs, start=1):
        event_role = {
            "modify": "modified",
            "delete": "deleted",
            "owner": "ownership",
        }.get(role, role)
        if operation == "create":
            reference_role = "create"
            event_operation = "create"
        else:
            reference_role = operation
            event_operation = operation
        event = _event(
            index,
            event_role,
            event_operation,
            file_names[role],
            base_time + timedelta(seconds=index * 3),
            before,
            after,
            reference,
        )
        expected = reference["rules"][reference_role]
        event["expected_alert"] = {
            "decoder": expected["decoder"],
            "rule": expected["rule"],
            "changed_attributes": expected["changed_attributes"],
        }
        events.append(event)

    scenario = {
        "schema_version": "1.0",
        "scenario_id": scenario_id,
        "student_id": student_id,
        "lab_id": LAB_ID,
        "hostname": hostname,
        "monitored_directory": MONITORED_PATH,
        "baseline_completed_before_events": True,
        "provenance": {
            "dataset_type": "synthetic_training_data",
            "student_events_are_synthetic": True,
            "expected_alerts_are_synthetic": True,
            "generated_from_verified_wazuh_reference": True,
            "reference_capture": reference,
        },
        "files": [
            _file_record("created", file_names["created"], None, created_state),
            _file_record("modified", file_names["modify"], modify_before, modify_after),
            _file_record("deleted", file_names["delete"], deleted_state, None),
            _file_record("permissions", file_names["permissions"], permissions_before, permissions_after),
            _file_record("ownership", file_names["owner"], owner_before, owner_after),
            _file_record("restart", file_names["restart"], None, restart_state),
        ],
        "events": events,
    }
    validate_scenario(scenario)
    return scenario


def build_fim_alerts(scenario: dict[str, Any]) -> dict[str, Any]:
    alerts = []
    for event in scenario["events"]:
        before = event["before"]
        after = event["after"]
        syscheck: dict[str, Any] = {
            "path": event["path"],
            "mode": "realtime",
            "event": event["syscheck_event"],
        }
        if event["operation"] == "create":
            state = after
            syscheck.update(
                {
                    "size_after": str(state["size_bytes"]),
                    "perm_after": state["permissions"],
                    "uid_after": str(state["uid"]),
                    "gid_after": str(state["gid"]),
                    "md5_after": state["md5"],
                    "sha1_after": state["sha1"],
                    "sha256_after": state["sha256"],
                }
            )
        elif event["operation"] == "modify":
            syscheck.update(
                {
                    "size_before": str(before["size_bytes"]),
                    "size_after": str(after["size_bytes"]),
                    "md5_before": before["md5"],
                    "md5_after": after["md5"],
                    "sha1_before": before["sha1"],
                    "sha1_after": after["sha1"],
                    "sha256_before": before["sha256"],
                    "sha256_after": after["sha256"],
                    "changed_attributes": event["expected_alert"]["changed_attributes"],
                }
            )
        elif event["operation"] == "delete":
            syscheck.update(
                {
                    "size_after": str(before["size_bytes"]),
                    "perm_after": before["permissions"],
                    "uid_after": str(before["uid"]),
                    "gid_after": str(before["gid"]),
                    "md5_after": before["md5"],
                    "sha1_after": before["sha1"],
                    "sha256_after": before["sha256"],
                }
            )
        elif event["operation"] == "permissions":
            syscheck.update(
                {
                    "size_after": str(after["size_bytes"]),
                    "perm_before": before["permissions"],
                    "perm_after": after["permissions"],
                    "md5_after": after["md5"],
                    "sha1_after": after["sha1"],
                    "sha256_after": after["sha256"],
                    "changed_attributes": event["expected_alert"]["changed_attributes"],
                }
            )
        elif event["operation"] == "ownership":
            syscheck.update(
                {
                    "size_after": str(after["size_bytes"]),
                    "uid_before": str(before["uid"]),
                    "uid_after": str(after["uid"]),
                    "gid_before": str(before["gid"]),
                    "gid_after": str(after["gid"]),
                    "md5_after": after["md5"],
                    "sha1_after": after["sha1"],
                    "sha256_after": after["sha256"],
                    "changed_attributes": event["expected_alert"]["changed_attributes"],
                }
            )
        alerts.append(
            {
                "timestamp": event["timestamp"],
                "agent": {"name": scenario["hostname"]},
                "location": "syscheck",
                "decoder": event["expected_alert"]["decoder"],
                "rule": event["expected_alert"]["rule"],
                "syscheck": syscheck,
                "provenance": "synthetic_expected_alert_based_on_verified_reference",
            }
        )
    return {
        "schema_version": "1.0",
        "student_id": scenario["student_id"],
        "lab_id": scenario["lab_id"],
        "scenario_id": scenario["scenario_id"],
        "provenance": "synthetic_expected_alerts_based_on_verified_wazuh_reference",
        "reference_capture": scenario["provenance"]["reference_capture"]["reference_file"],
        "alerts": alerts,
    }


def validate_scenario(scenario: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "scenario_id",
        "student_id",
        "lab_id",
        "hostname",
        "monitored_directory",
        "baseline_completed_before_events",
        "provenance",
        "files",
        "events",
    }
    if not required.issubset(scenario):
        raise ValueError(f"Lab 4 scenario is missing fields: {sorted(required - scenario.keys())}")
    if scenario["schema_version"] != "1.0" or scenario["lab_id"] != LAB_ID:
        raise ValueError("unsupported Lab 4 schema or lab ID")
    if not _SAFE_ID.fullmatch(scenario["student_id"]):
        raise ValueError("invalid Lab 4 student ID")
    if (
        not isinstance(scenario["scenario_id"], str)
        or not _SAFE_ID.fullmatch(scenario["scenario_id"])
        or not isinstance(scenario["hostname"], str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", scenario["hostname"])
    ):
        raise ValueError("invalid Lab 4 scenario ID or hostname")
    if not scenario["baseline_completed_before_events"]:
        raise ValueError("Lab 4 file operations must follow the baseline scan")
    provenance = scenario["provenance"]
    if (
        provenance.get("dataset_type") != "synthetic_training_data"
        or provenance.get("student_events_are_synthetic") is not True
        or provenance.get("expected_alerts_are_synthetic") is not True
        or provenance.get("generated_from_verified_wazuh_reference") is not True
    ):
        raise ValueError("Lab 4 scenario provenance must separate synthetic data from verified reference evidence")
    reference = _verified_reference()
    if provenance.get("reference_capture") != reference:
        raise ValueError("Lab 4 expected rule data does not match the verified reference capture")
    if scenario["monitored_directory"] != MONITORED_PATH:
        raise ValueError("Lab 4 scenario uses an unexpected monitored directory")
    files = scenario["files"]
    events = scenario["events"]
    if not isinstance(files, list) or len(files) != 6 or not isinstance(events, list) or len(events) != 10:
        raise ValueError("Lab 4 requires six file records and ten ordered FIM operations")
    file_names = [record["file_name"] for record in files]
    if len(set(file_names)) != len(file_names):
        raise ValueError("Lab 4 scenario file names must be unique")
    file_roles = [record.get("role") for record in files]
    if len(set(file_roles)) != len(file_roles):
        raise ValueError("Lab 4 file roles must be unique")
    for record in files:
        if record.get("path") != f"{MONITORED_PATH}/{record['file_name']}":
            raise ValueError("Lab 4 file path must stay inside the monitored directory")
        for state_key in ("initial_state", "final_state"):
            state = record.get(state_key)
            if state is None:
                continue
            _validate_state(state)
    if set(file_roles) != {"created", "modified", "deleted", "permissions", "ownership", "restart"}:
        raise ValueError("Lab 4 file roles are incomplete")
    live: dict[str, dict[str, Any]] = {}
    if [event.get("sequence") for event in events] != list(range(1, 11)):
        raise ValueError("Lab 4 event sequence must be ordered from 1 through 10")
    timestamps = [event.get("timestamp") for event in events]
    if len(set(timestamps)) != len(timestamps):
        raise ValueError("Lab 4 event timestamps must be unique")
    try:
        parsed_timestamps = [
            datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            for timestamp in timestamps
        ]
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("Lab 4 event timestamps must be ISO 8601") from exc
    if any(timestamp.tzinfo is None for timestamp in parsed_timestamps) or parsed_timestamps != sorted(parsed_timestamps):
        raise ValueError("Lab 4 event timestamps must be timezone-aware and ordered")
    file_map = {record["file_name"]: record for record in files}
    initial_states: dict[str, dict[str, Any]] = {}
    for event in events:
        file_name = event.get("file_name")
        if file_name not in file_map or event.get("path") != f"{MONITORED_PATH}/{file_name}":
            raise ValueError("Lab 4 event references an unknown or unsafe file")
        role = event.get("file_role")
        expected_role = {
            "modify": "modified",
            "delete": "deleted",
            "owner": "ownership",
        }.get(role, role)
        if file_map[file_name]["role"] != expected_role:
            raise ValueError("Lab 4 event role does not match its file record")
        operation = event.get("operation")
        if operation not in _OPERATIONS or event.get("syscheck_event") != _OPERATIONS[operation]:
            raise ValueError("Lab 4 operation does not match its expected syscheck event type")
        if operation == "create":
            if file_name in live or event.get("before") is not None or not isinstance(event.get("after"), dict):
                raise ValueError("Lab 4 create event must add a previously absent file")
            _validate_state(event["after"])
            live[file_name] = event["after"]
            declared_initial = file_map[file_name]["initial_state"]
            if declared_initial is not None and declared_initial != event["after"]:
                raise ValueError("Lab 4 file initial state does not match its create operation")
            initial_states[file_name] = declared_initial
        elif operation == "delete":
            if file_name not in live or event.get("before") != live[file_name] or event.get("after") is not None:
                raise ValueError("Lab 4 delete event must remove an existing file")
            _validate_state(event["before"])
            del live[file_name]
        else:
            if file_name not in live or event.get("before") != live[file_name] or not isinstance(event.get("after"), dict):
                raise ValueError("Lab 4 change event must reference the previous file state")
            _validate_state(event["before"])
            _validate_state(event["after"])
            if operation in {"permissions", "ownership"} and event["before"]["content"] != event["after"]["content"]:
                raise ValueError("metadata-only FIM changes must not alter file content")
            if operation in {"permissions", "ownership"} and event["before"]["sha256"] != event["after"]["sha256"]:
                raise ValueError("metadata-only FIM changes must preserve file hashes")
            live[file_name] = event["after"]
        if event.get("provenance") != "synthetic_training_data":
            raise ValueError("each student event must be labelled synthetic")
        expected = reference["rules"]["create" if operation == "create" else operation]
        actual_expected = event.get("expected_alert", {})
        if (
            actual_expected.get("rule") != expected["rule"]
            or actual_expected.get("decoder") != expected["decoder"]
            or actual_expected.get("changed_attributes") != expected["changed_attributes"]
        ):
            raise ValueError("synthetic event rule ID/severity must derive from verified Wazuh evidence")
    if [event["operation"] for event in events] != [
        "create",
        "create",
        "modify",
        "create",
        "delete",
        "create",
        "permissions",
        "create",
        "ownership",
        "create",
    ]:
        raise ValueError("Lab 4 event sequence is inconsistent")
    if events[2]["before"]["sha256"] == events[2]["after"]["sha256"]:
        raise ValueError("Lab 4 content modification must change the content hash")
    if events[6]["before"]["permissions"] == events[6]["after"]["permissions"]:
        raise ValueError("Lab 4 permissions operation must change the permissions")
    if events[8]["before"]["uid"] == events[8]["after"]["uid"] or events[8]["before"]["gid"] == events[8]["after"]["gid"]:
        raise ValueError("Lab 4 ownership operation must change owner and group")
    for record in files:
        if record["initial_state"] != initial_states.get(record["file_name"]):
            raise ValueError("Lab 4 file initial state does not match its create operation")
        if record["final_state"] != live.get(record["file_name"]):
            raise ValueError("Lab 4 file final state does not match its operation sequence")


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
    scenarios: list[dict[str, Any]] = []
    for current_id in ids:
        scenario = generate_scenario(current_id, rng)
        questions, answer_key = build_assessment(scenario)
        student_dir = output_dir / current_id / LAB_ID
        key_dir = keys_root / current_id / LAB_ID
        student_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        _write_json(student_dir / "scenario.json", scenario)
        _write_json(student_dir / "fim-alerts.json", build_fim_alerts(scenario))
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
