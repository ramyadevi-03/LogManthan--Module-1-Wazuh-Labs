"""Capture uniquely tagged Lab 4 FIM alerts from the Manager and Indexer."""

from __future__ import annotations

import argparse
import base64
from collections import deque
from datetime import datetime, timezone
import json
import os
import re
import ssl
import sys
import time
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen


ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
INDEXER_URL = "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search"
MONITORED_PATH = "/opt/logmanthan-labs/lab04/monitored/"
SAFE_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SYSCHECK_FIELDS = (
    "path",
    "mode",
    "size_before",
    "size_after",
    "perm_before",
    "perm_after",
    "uid_before",
    "uid_after",
    "gid_before",
    "gid_after",
    "md5_before",
    "md5_after",
    "sha1_before",
    "sha1_after",
    "sha256_before",
    "sha256_after",
    "uname_before",
    "uname_after",
    "gname_before",
    "gname_after",
    "mtime_before",
    "mtime_after",
    "inode_before",
    "inode_after",
    "changed_attributes",
    "event",
)


def _safe_run_id(run_id: str) -> None:
    if not SAFE_RUN_ID.fullmatch(run_id):
        raise ValueError("run ID contains invalid characters")


def _matches_run(alert: dict[str, Any], run_id: str) -> bool:
    syscheck = alert.get("syscheck")
    path = syscheck.get("path") if isinstance(syscheck, dict) else None
    return (
        alert.get("location") == "syscheck"
        and isinstance(path, str)
        and path.startswith(MONITORED_PATH)
        and run_id in path
    )


def _alert_key(alert: dict[str, Any]) -> tuple[str, str, str]:
    syscheck = alert.get("syscheck", {})
    return (
        str(syscheck.get("path", "")),
        str(syscheck.get("event", "")),
        str(alert.get("timestamp", "")),
    )


def _sanitized_alert(alert: dict[str, Any]) -> dict[str, Any]:
    agent = alert.get("agent", {})
    rule = alert.get("rule", {})
    decoder = alert.get("decoder", {})
    syscheck = alert.get("syscheck", {})
    return {
        "timestamp": alert.get("timestamp"),
        "agent": {
            "id": agent.get("id"),
            "name": agent.get("name"),
        },
        "location": alert.get("location"),
        "decoder": {"name": decoder.get("name")} if decoder else None,
        "rule": {
            "id": str(rule.get("id")) if rule.get("id") is not None else None,
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups", []),
        },
        "syscheck": {
            field: syscheck[field]
            for field in SYSCHECK_FIELDS
            if field in syscheck
        },
    }


def _read_manager_alerts(run_id: str) -> list[dict[str, Any]]:
    try:
        with open(ALERTS_PATH, encoding="utf-8") as alerts_file:
            alerts = [
                json.loads(line)
                for line in deque(alerts_file, maxlen=50000)
                if line.strip()
            ]
    except OSError as exc:
        raise RuntimeError(f"could not read Manager alerts at {ALERTS_PATH}") from exc
    return [alert for alert in alerts if _matches_run(alert, run_id)]


def _query_indexer(run_id: str, timeout: int) -> list[dict[str, Any]]:
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    query = {
        "size": 1000,
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": [{"term": {"location": "syscheck"}}],
                "should": [
                    {"match_phrase": {"syscheck.path": run_id}},
                    {"match_phrase": {"full_log": run_id}},
                ],
                "minimum_should_match": 1,
            }
        },
    }
    authorization = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    request = Request(
        INDEXER_URL,
        data=json.dumps(query).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {authorization}",
        },
        method="POST",
    )
    try:
        with urlopen(
            request,
            context=ssl._create_unverified_context(),
            timeout=timeout,
        ) as response:
            result = json.load(response)
    except (OSError, URLError, ValueError) as exc:
        raise RuntimeError("could not query the Wazuh Indexer for Lab 4 FIM alerts") from exc
    hits = result.get("hits", {}).get("hits", [])
    return [
        hit.get("_source", {})
        for hit in hits
        if isinstance(hit.get("_source"), dict)
        and _matches_run(hit["_source"], run_id)
    ]


def capture(run_id: str, wait_seconds: int, poll_seconds: int) -> dict[str, Any]:
    _safe_run_id(run_id)
    manager_alerts = _read_manager_alerts(run_id)
    if not manager_alerts:
        raise RuntimeError(f"no Lab 4 FIM alerts found in Manager for run {run_id}")
    manager_keys = {_alert_key(alert) for alert in manager_alerts}
    deadline = time.monotonic() + wait_seconds
    indexed_alerts: list[dict[str, Any]] = []
    while True:
        indexed_alerts = _query_indexer(run_id, timeout=20)
        indexed_keys = {_alert_key(alert) for alert in indexed_alerts}
        if manager_keys.issubset(indexed_keys):
            break
        if time.monotonic() >= deadline:
            missing = len(manager_keys - indexed_keys)
            raise RuntimeError(
                f"Indexer is missing {missing} of {len(manager_keys)} Manager FIM alerts for run {run_id}"
            )
        time.sleep(poll_seconds)
    return {
        "schema_version": "1.0",
        "capture_kind": "verified_wazuh_fim_manager_and_indexer_alerts",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "provenance": "actual controlled Wazuh 4.14.11 alerts; agent IP omitted",
        "run_id": run_id,
        "manager_alerts": [_sanitized_alert(alert) for alert in manager_alerts],
        "indexed_alerts": [_sanitized_alert(alert) for alert in indexed_alerts],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--wait-seconds", type=int, default=90)
    parser.add_argument("--poll-seconds", type=int, default=3)
    args = parser.parse_args()
    if args.wait_seconds < 0 or args.poll_seconds < 1:
        raise ValueError("wait-seconds must be non-negative and poll-seconds must be positive")
    print(json.dumps(capture(args.run_id, args.wait_seconds, args.poll_seconds), indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Lab 4 alert capture failed: {exc}", file=sys.stderr)
        raise
