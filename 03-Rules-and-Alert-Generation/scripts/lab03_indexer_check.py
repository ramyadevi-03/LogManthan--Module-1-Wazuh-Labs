"""Verify Lab 3 frequency alerts in manager alerts.json and the Wazuh Indexer."""

from __future__ import annotations

import argparse
import base64
from collections import deque
import json
import os
import ssl
import sys
from urllib.request import Request, urlopen
from typing import Any


ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
RULE_ID = "100315"
LOG_SOURCE = "/var/log/lab/lab03/events.log"


def _level(source: dict[str, Any]) -> int | None:
    try:
        return int(source.get("rule", {}).get("level"))
    except (TypeError, ValueError):
        return None


def _matches_alert(source: dict[str, Any], source_ip: str, username: str) -> bool:
    data = source.get("data", {})
    return (
        str(source.get("rule", {}).get("id")) == RULE_ID
        and source.get("location") == LOG_SOURCE
        and data.get("srcip") == source_ip
        and data.get("srcuser") == username
        and source.get("decoder", {}).get("name") == "lm_lab02_custom_app_fields"
        and _level(source) == 10
    )


def _query_indexer(source_ip: str, username: str) -> dict[str, Any] | None:
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    query = {
        "size": 20,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"rule.id": RULE_ID}},
                    {"match_phrase": {"full_log": f"user={username} srcip={source_ip}"}},
                    {"match_phrase": {"location": LOG_SOURCE}},
                ]
            }
        },
    }
    authorization = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    request = Request(
        "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search",
        data=json.dumps(query).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {authorization}"},
        method="POST",
    )
    with urlopen(request, context=ssl._create_unverified_context(), timeout=20) as response:
        result = json.load(response)
    for hit in result.get("hits", {}).get("hits", []):
        source = hit.get("_source", {})
        if _matches_alert(source, source_ip, username):
            return source
    return None


def _assert_no_threshold_alert(source_ip: str) -> None:
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    query = {
        "size": 1,
        "query": {
            "bool": {
                "must": [
                    {"term": {"rule.id": RULE_ID}},
                    {"match_phrase": {"full_log": f"srcip={source_ip}"}},
                    {"match_phrase": {"location": LOG_SOURCE}},
                ]
            }
        },
    }
    authorization = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    request = Request(
        "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search",
        data=json.dumps(query).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {authorization}"},
        method="POST",
    )
    with urlopen(request, context=ssl._create_unverified_context(), timeout=20) as response:
        result = json.load(response)
    if result.get("hits", {}).get("hits"):
        raise RuntimeError(f"Unexpected indexed frequency alert for independent source {source_ip}")


def _assert_no_manager_threshold_alert(alerts: list[dict[str, Any]], source_ip: str) -> None:
    for alert in alerts:
        rule = alert.get("rule", {})
        data = alert.get("data", {})
        if (
            str(rule.get("id")) == RULE_ID
            and alert.get("location") == LOG_SOURCE
            and data.get("srcip") == source_ip
        ):
            raise RuntimeError(f"Unexpected Manager frequency alert for independent source {source_ip}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ip", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--negative-source-ip", action="append", default=[])
    args = parser.parse_args()

    with open(ALERTS_PATH, encoding="utf-8") as alerts_file:
        manager_alerts = [json.loads(line) for line in deque(alerts_file, maxlen=10000) if line.strip()]
    manager_hit = next(
        (
            alert
            for alert in reversed(manager_alerts)
            if _matches_alert(alert, args.source_ip, args.username)
        ),
        None,
    )
    if manager_hit is None:
        raise RuntimeError("No matching Lab 3 rule 100315 alert was found in Manager alerts.json")
    indexed = _query_indexer(args.source_ip, args.username)
    if indexed is None:
        raise RuntimeError("No matching Lab 3 rule 100315 alert was found in the Wazuh Indexer")
    for address in args.negative_source_ip:
        _assert_no_manager_threshold_alert(manager_alerts, address)
        _assert_no_threshold_alert(address)

    print(
        json.dumps(
            {
                "status": "verified",
                "manager_alert": {
                    "timestamp": manager_hit.get("timestamp"),
                    "agent": manager_hit.get("agent"),
                    "location": manager_hit.get("location"),
                    "predecoder": manager_hit.get("predecoder"),
                    "decoder": manager_hit.get("decoder"),
                    "data": manager_hit.get("data"),
                    "rule": manager_hit.get("rule"),
                },
                "indexed_alert": {
                    "timestamp": indexed.get("timestamp"),
                    "agent": indexed.get("agent"),
                    "location": indexed.get("location"),
                    "decoder": indexed.get("decoder"),
                    "data": indexed.get("data"),
                    "rule": indexed.get("rule"),
                },
                "checked_negative_source_ips": args.negative_source_ip,
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Lab 3 indexed-alert verification failed: {exc}", file=sys.stderr)
        raise
