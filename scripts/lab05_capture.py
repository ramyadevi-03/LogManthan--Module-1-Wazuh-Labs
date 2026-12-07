"""Capture actual Lab 5 SCA results through the authenticated Wazuh API."""

from __future__ import annotations

import argparse
import base64
from collections import deque
from datetime import datetime, timedelta, timezone
import json
import os
import re
import ssl
import sys
import time
from copy import deepcopy
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_URL = "https://127.0.0.1:55000"
POLICY_ID = "logmanthan_lab05_sca_v1"
POLICY_NAME = "LogManthan Lab 5 Controlled Configuration Assessment"
ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
INDEXER_URL = "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search"


def _request(url: str, method: str = "GET", headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    request = Request(url, headers=headers or {}, method=method)
    try:
        with urlopen(request, context=ssl._create_unverified_context(), timeout=timeout) as response:
            return json.load(response)
    except (OSError, URLError, HTTPError, ValueError) as exc:
        raise RuntimeError(f"Wazuh API request failed for {url.rsplit('/', 1)[-1]}") from exc


def _token() -> str:
    username = os.environ.get("API_USERNAME")
    password = os.environ.get("API_PASSWORD")
    if not username or not password:
        raise RuntimeError("Manager environment does not contain Wazuh API credentials")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    result = _request(
        f"{API_URL}/security/user/authenticate",
        method="POST",
        headers={"Authorization": f"Basic {auth}"},
    )
    token = result.get("data", {}).get("token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Wazuh API authentication returned no token")
    return token


def _api_get(path: str, token: str) -> dict[str, Any]:
    response = _request(f"{API_URL}{path}", headers={"Authorization": f"Bearer {token}"})
    if not isinstance(response, dict) or response.get("error") not in (0, None):
        raise RuntimeError(f"Wazuh API returned an unsuccessful response for {path}")
    return response


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    normalized = value.replace("Z", "+00:00")
    normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized)
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _manager_sca_alerts(
    policy_name: str,
    start_scan: str,
    end_scan: str,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    start_time = _parse_timestamp(start_scan)
    end_time = _parse_timestamp(end_scan)
    if start_time is None or end_time is None:
        raise RuntimeError("Wazuh API returned invalid SCA scan timestamps")
    lower_bound = start_time - timedelta(seconds=5)
    upper_bound = end_time + timedelta(seconds=20)
    try:
        with open(ALERTS_PATH, encoding="utf-8") as alerts_file:
            lines = deque(alerts_file, maxlen=50000)
    except OSError as exc:
        raise RuntimeError(f"could not read Manager alerts at {ALERTS_PATH}") from exc
    results = []
    diagnostics = {
        "lines_read": len(lines),
        "matching_policy": 0,
        "matching_location": 0,
        "timestamps_parsed": 0,
        "within_scan_window": 0,
    }
    for line in lines:
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
        except ValueError as exc:
            raise RuntimeError("Manager alerts contain malformed JSON") from exc
        data = alert.get("data", {}).get("sca", {})
        event_time = _parse_timestamp(alert.get("timestamp"))
        if data.get("policy") == policy_name:
            diagnostics["matching_policy"] += 1
        if alert.get("location") == "sca":
            diagnostics["matching_location"] += 1
        if event_time is not None:
            diagnostics["timestamps_parsed"] += 1
        if (
            alert.get("location") == "sca"
            and data.get("policy") == policy_name
            and event_time is not None
            and lower_bound <= event_time <= upper_bound
        ):
            diagnostics["within_scan_window"] += 1
            sanitized = deepcopy(alert)
            agent = sanitized.get("agent")
            if isinstance(agent, dict):
                agent.pop("ip", None)
            results.append(sanitized)
    return results, diagnostics


def _indexer_sca_alerts(
    manager_alerts: list[dict[str, Any]],
    wait_seconds: int,
) -> list[dict[str, Any]]:
    scan_ids = {
        str(alert.get("data", {}).get("sca", {}).get("scan_id"))
        for alert in manager_alerts
        if alert.get("data", {}).get("sca", {}).get("scan_id") is not None
    }
    if not scan_ids:
        return []
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    auth = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    body = {
        "size": 500,
        "sort": [{"timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": [{"term": {"location": "sca"}}],
                "must": [{"terms": {"data.sca.scan_id": sorted(scan_ids)}}],
            }
        },
    }
    request = Request(
        INDEXER_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"},
        method="POST",
    )
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            with urlopen(
                request,
                context=ssl._create_unverified_context(),
                timeout=20,
            ) as response:
                result = json.load(response)
        except (OSError, URLError, HTTPError, ValueError) as exc:
            raise RuntimeError("could not query the Indexer for Lab 5 SCA alerts") from exc
        hits = result.get("hits", {}).get("hits", [])
        alerts = [
            hit.get("_source", {})
            for hit in hits
            if isinstance(hit.get("_source"), dict)
            and str(hit["_source"].get("data", {}).get("sca", {}).get("scan_id")) in scan_ids
        ]
        indexed_keys = {_alert_key(alert) for alert in alerts}
        manager_keys = {_alert_key(alert) for alert in manager_alerts}
        if manager_keys.issubset(indexed_keys) or time.monotonic() >= deadline:
            for alert in alerts:
                agent = alert.get("agent")
                if isinstance(agent, dict):
                    agent.pop("ip", None)
            return alerts
        time.sleep(3)


def _alert_key(alert: dict[str, Any]) -> tuple[str, str, str]:
    data = alert.get("data", {}).get("sca", {})
    check = data.get("check", {})
    return (
        str(data.get("scan_id", "")),
        str(check.get("id", "")),
        str(check.get("result", "")),
    )


def capture(agent_id: str, phase: str, expected_state: str, wait_seconds: int) -> dict[str, Any]:
    token = _token()
    deadline = time.monotonic() + wait_seconds
    latest_summary: dict[str, Any] | None = None
    latest_checks: dict[str, Any] | None = None
    while True:
        summary_response = _api_get(f"/sca/{agent_id}", token)
        summaries = summary_response.get("data", {}).get("affected_items", [])
        matching = [
            item
            for item in summaries
            if item.get("policy_id") == POLICY_ID or item.get("name") == POLICY_NAME
        ]
        if matching:
            latest_summary = matching[0]
            policy_id = str(latest_summary.get("policy_id", POLICY_ID))
            checks_response = _api_get(f"/sca/{agent_id}/checks/{policy_id}", token)
            check_items = checks_response.get("data", {}).get("affected_items", [])
            latest_checks = {
                "data": checks_response,
                "checks": check_items,
            }
            if len(check_items) >= 10:
                states = [str(check.get("result", "")).casefold() for check in check_items]
                if expected_state == "initial" and any(state in {"failed", "passed"} for state in states):
                    break
                if expected_state == "remediated" and states.count("passed") >= 10:
                    break
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"timed out waiting for actual {expected_state} SCA results from agent {agent_id}"
            )
        time.sleep(3)

    if latest_summary is None or latest_checks is None:
        raise RuntimeError("Wazuh API returned no Lab 5 SCA policy results")
    checks = latest_checks["checks"]
    states = [str(check.get("result", "")).casefold() for check in checks]
    passed = states.count("passed")
    failed = states.count("failed")
    not_applicable = states.count("not applicable") + states.count("not_applicable")
    computed_score = round(100 * passed / len(checks), 2) if checks else 0
    reported_score = latest_summary.get("score")
    try:
        score_matches = round(float(reported_score), 2) == computed_score
    except (TypeError, ValueError):
        score_matches = False
    manager_alerts, manager_alert_diagnostics = _manager_sca_alerts(
        POLICY_NAME,
        str(latest_summary.get("start_scan", "")),
        str(latest_summary.get("end_scan", "")),
    )
    indexer_alerts = _indexer_sca_alerts(manager_alerts, wait_seconds=30)
    return {
        "schema_version": "1.0",
        "capture_kind": "verified_wazuh_sca_api_results",
        "provenance": "Actual Wazuh API response and Indexer SCA alerts from the reference agent.",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "wazuh_version": "4.14.11",
        "agent_id": agent_id,
        "phase": phase,
        "expected_state": expected_state,
        "policy_id": POLICY_ID,
        "policy_name": POLICY_NAME,
        "summary": latest_summary,
        "checks": checks,
        "manager_alerts": manager_alerts,
        "manager_alert_diagnostics": manager_alert_diagnostics,
        "check_counts": {
            "total": len(checks),
            "passed": passed,
            "failed": failed,
            "not_applicable": not_applicable,
        },
        "score_validation": {
            "api_reported_score": reported_score,
            "computed_passed_over_total_percent": computed_score,
            "matches": score_matches,
        },
        "summary_api_response": summary_response,
        "checks_api_response": latest_checks["data"],
        "indexed_sca_alerts": indexer_alerts,
        "indexed_alert_count": len(indexer_alerts),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-id", default="001")
    parser.add_argument("--phase", choices=("initial", "remediated"), required=True)
    parser.add_argument("--expected-state", choices=("initial", "remediated"), required=True)
    parser.add_argument("--wait-seconds", type=int, default=240)
    args = parser.parse_args()
    if args.wait_seconds < 1:
        raise ValueError("wait-seconds must be positive")
    result = capture(args.agent_id, args.phase, args.expected_state, args.wait_seconds)
    if not result["score_validation"]["matches"]:
        raise RuntimeError("Wazuh SCA API score does not equal the score computed from actual checks")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Lab 5 SCA capture failed: {exc}", file=sys.stderr)
        raise
