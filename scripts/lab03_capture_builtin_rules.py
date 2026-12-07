"""Capture selected built-in Wazuh rule XML from the running manager."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from typing import Any


RULESET_DIR = Path("/var/ossec/ruleset/rules")
RULE_IDS = ("5710", "5403", "31101", "40700")


def _version() -> str:
    result = subprocess.run(
        ["/var/ossec/bin/wazuh-logtest", "-V"],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    lines = (result.stdout + result.stderr).strip().splitlines()
    version = next((line for line in lines if line.startswith("Wazuh v")), None)
    if version is None:
        raise RuntimeError("Wazuh logtest did not report its version")
    return version


def _rule_sources() -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {rule_id: [] for rule_id in RULE_IDS}
    pattern = {
        rule_id: re.compile(r"<rule\b(?=[^>]*\bid=[\"']" + rule_id + r"[\"'])[^>]*>")
        for rule_id in RULE_IDS
    }
    for path in RULESET_DIR.rglob("*.xml"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule_id, start_pattern in pattern.items():
            for match in start_pattern.finditer(text):
                closing = text.find("</rule>", match.end())
                if closing < 0:
                    raise ValueError(f"Unclosed rule {rule_id} in {path}")
                block_end = closing + len("</rule>")
                xml = text[match.start():block_end]
                rule_attrs = re.search(r"<rule\b([^>]*)>", xml)
                level_match = re.search(r"\blevel=[\"']([^\"']+)[\"']", rule_attrs.group(1) if rule_attrs else "")
                description = re.search(r"<description>(.*?)</description>", xml, re.DOTALL)
                groups = re.findall(r"<group>(.*?)</group>", xml, re.DOTALL)
                result[rule_id].append(
                    {
                        "id": rule_id,
                        "level": level_match.group(1) if level_match else None,
                        "description": re.sub(r"\s+", " ", description.group(1)).strip() if description else None,
                        "groups": [item.strip() for item in groups],
                        "source_file": str(path.relative_to(RULESET_DIR)).replace("\\", "/"),
                        "source_xml": xml,
                    }
                )
    for rule_id, matches in result.items():
        if len(matches) != 1:
            raise RuntimeError(f"Expected one installed Wazuh rule {rule_id}; found {len(matches)}")
    return result


def main() -> None:
    print(
        json.dumps(
            {
                "capture_kind": "installed_wazuh_builtin_rule_source",
                "wazuh_version": _version(),
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "provenance": "rule XML captured from the running Wazuh manager ruleset; not modified",
                "rules": _rule_sources(),
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
