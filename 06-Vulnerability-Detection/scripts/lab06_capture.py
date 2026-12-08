"""Capture authenticated Lab 6 inventory evidence and vulnerability-index status."""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen


API_URL = "https://127.0.0.1:55000"
INDEXER_URL = "https://wazuh.indexer:9200"
AGENT_ID = "002"


def _get(url: str, headers: dict[str, str], method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = Request(url, data=data, headers=headers, method=method)
    with urlopen(request, context=ssl._create_unverified_context(), timeout=30) as response:
        return json.load(response)


def _token() -> str:
    username = os.environ.get("API_USERNAME")
    password = os.environ.get("API_PASSWORD")
    if not username or not password:
        raise RuntimeError("Manager environment does not contain Wazuh API credentials")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    response = _get(
        f"{API_URL}/security/user/authenticate",
        {"Authorization": f"Basic {auth}"},
        "POST",
    )
    token = response.get("data", {}).get("token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Wazuh API returned no token")
    return token


def _indexer_search(path: str, body: dict[str, Any]) -> dict[str, Any]:
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    auth = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    return _get(
        f"{INDEXER_URL}{path}",
        {"Authorization": f"Basic {auth}", "Content-Type": "application/json"},
        "POST",
        body,
    )


def capture(phase: str) -> dict[str, Any]:
    token = _token()
    agents_response = _get(
        f"{API_URL}/agents?limit=500",
        {"Authorization": f"Bearer {token}"},
    )
    agents = agents_response.get("data", {}).get("affected_items", [])
    agent = next(
        (item for item in agents if str(item.get("id")) == AGENT_ID),
        None,
    )
    if isinstance(agent, dict):
        agent.pop("ip", None)
        agent.pop("registerIP", None)
    os_inventory = _indexer_search(
        "/wazuh-states-inventory-system-*/_search",
        {"size": 10, "query": {"term": {"agent.id": AGENT_ID}}},
    )
    package_inventory = _indexer_search(
        "/wazuh-states-inventory-packages-*/_search",
        {"size": 1000, "query": {"term": {"agent.id": AGENT_ID}}},
    )
    vulnerabilities = _indexer_search(
        "/wazuh-states-vulnerabilities-*/_search",
        {"size": 1000, "query": {"term": {"agent.id": AGENT_ID}}},
    )
    matching_alerts = _indexer_search(
        "/wazuh-alerts-*/_search",
        {
            "size": 1,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"agent.id": AGENT_ID}},
                        {"query_string": {"query": '"CVE-2023-38545"'}},
                    ]
                }
            },
        },
    )
    os_hits = os_inventory.get("hits", {}).get("hits", [])
    package_hits = package_inventory.get("hits", {}).get("hits", [])
    vulnerability_hits = vulnerabilities.get("hits", {}).get("hits", [])
    for hit_list in (os_hits, package_hits, vulnerability_hits):
        for hit in hit_list:
            source = hit.get("_source", {})
            agent_source = source.get("agent")
            if isinstance(agent_source, dict):
                agent_source.pop("host", None)
    alert_total = matching_alerts.get("hits", {}).get("total", 0)
    if isinstance(alert_total, dict):
        alert_total = alert_total.get("value", 0)
    log_path = Path("/var/ossec/logs/ossec.log")
    try:
        log_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise RuntimeError(f"could not read Wazuh scanner log: {log_path}") from exc
    scanner_logs = [
        line for line in log_lines
        if "vulnerability-scanner" in line.lower() or "wazuh-modulesd:syscollector" in line.lower()
    ][-40:]
    return {
        "schema_version": "1.0",
        "capture_kind": "lab06_live_inventory_and_vulnerability_status",
        "provenance": "Actual Wazuh API, Syscollector, and Indexer evidence. Missing native vulnerability records are reported as missing, not fabricated.",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "wazuh_version": "4.14.11",
        "agent_id": AGENT_ID,
        "phase": phase,
        "agent": agent,
        "operating_system": [hit["_source"] for hit in os_hits],
        "packages": [hit["_source"] for hit in package_hits],
        "package_count": len(package_hits),
        "vulnerabilities": [hit["_source"] for hit in vulnerability_hits],
        "vulnerability_count": len(vulnerability_hits),
        "matching_cve_alert_count": int(alert_total),
        "scanner_log_evidence": scanner_logs,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("pre-remediation", "post-remediation"), required=True)
    args = parser.parse_args()
    print(json.dumps(capture(args.phase), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
