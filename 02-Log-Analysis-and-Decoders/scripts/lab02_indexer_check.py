"""Verify that a Lab 2 custom-decoder alert reached the Wazuh Indexer."""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
from urllib.request import Request, urlopen


QUERY = {
    "size": 1,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {
        "bool": {
            "must": [
                {"term": {"rule.id": "100210"}},
                {"match_phrase": {"location": "/var/log/lab/lab02/events.log"}},
            ]
        }
    },
}


def main() -> None:
    password = os.environ.get("INDEXER_PASSWORD")
    if not password:
        raise RuntimeError("Manager environment does not contain INDEXER_PASSWORD")
    authorization = base64.b64encode(f"admin:{password}".encode("utf-8")).decode("ascii")
    request = Request(
        "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search",
        data=json.dumps(QUERY).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {authorization}"},
        method="POST",
    )
    with urlopen(request, context=ssl._create_unverified_context(), timeout=20) as response:
        result = json.load(response)
    hits = result.get("hits", {}).get("hits", [])
    if not hits:
        raise RuntimeError("No Lab 2 custom-decoder alert was found in the Wazuh Indexer")
    source = hits[0].get("_source", {})
    decoder = source.get("decoder", {})
    data = source.get("data", {})
    rule = source.get("rule", {})
    required_fields = {"srcuser", "srcip", "app", "action", "status"}
    if (
        decoder.get("name") != "lm_lab02_custom_app_fields"
        or not required_fields.issubset(data)
        or str(rule.get("id")) != "100210"
        or rule.get("level") != 3
    ):
        raise RuntimeError("Indexed Lab 2 alert is missing verified custom decoder fields")
    print(
        json.dumps(
            {
                "status": "verified",
                "timestamp": source.get("timestamp"),
                "agent": source.get("agent"),
                "location": source.get("location"),
                "predecoder": source.get("predecoder"),
                "decoder": decoder,
                "data": data,
                "rule": {key: rule.get(key) for key in ("id", "level", "description")},
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Indexer verification failed: {exc}", file=sys.stderr)
        raise
