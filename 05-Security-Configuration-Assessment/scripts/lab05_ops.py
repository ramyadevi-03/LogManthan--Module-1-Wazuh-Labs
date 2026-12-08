"""Safely provision and inspect only the dedicated Lab 5 fixture volume."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
from typing import Any


ROOT = Path("/opt/logmanthan-labs/lab05")
LIVE = ROOT / "live"
FIXTURES = ROOT / "fixtures"
STATES = {"initial", "remediated"}


def _regular_tree(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f"expected a real Lab 5 directory: {root}")
    found: list[Path] = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Lab 5 fixture trees cannot contain symlinks: {path}")
        if path.is_file():
            found.append(path)
        elif not path.is_dir():
            raise ValueError(f"unsupported Lab 5 fixture item: {path}")
    if not found:
        raise ValueError(f"Lab 5 fixture set is empty: {root}")
    return found


def _snapshot(live: Path) -> dict[str, Any]:
    files = _regular_tree(live)
    records = []
    for path in sorted(files):
        content = path.read_bytes()
        records.append(
            {
                "path": str(path),
                "relative_path": str(path.relative_to(live)).replace("\\", "/"),
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "content": content.decode("utf-8"),
            }
        )
    return {"root": str(live), "files": records}


def apply_state(state: str, root: Path = ROOT) -> dict[str, Any]:
    if state not in STATES:
        raise ValueError(f"unsupported Lab 5 fixture state: {state}")
    live = root / "live"
    source = root / "fixtures" / state
    _regular_tree(source)
    live.mkdir(parents=True, exist_ok=True)
    if live.is_symlink() or not live.is_dir():
        raise ValueError("Lab 5 live fixture destination must be a real directory")
    for path in live.iterdir():
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
        else:
            raise ValueError(f"unsupported item in Lab 5 live volume: {path}")
    shutil.copytree(source, live, dirs_exist_ok=True)
    snapshot = _snapshot(live)
    snapshot["state"] = state
    return snapshot


def perform(operation: str) -> dict[str, Any]:
    if operation in STATES:
        return apply_state(operation)
    if operation == "snapshot":
        return _snapshot(LIVE)
    if operation == "scan-count":
        log_path = Path("/var/ossec/logs/ossec.log")
        try:
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            raise RuntimeError(f"could not read Wazuh agent log: {log_path}") from exc
        return {
            "completed_scans": sum("Security Configuration Assessment scan finished." in line for line in lines),
            "policy_evaluations": sum(
                "Evaluation finished for policy" in line and "lab05_training.yml" in line
                for line in lines
            ),
        }
    raise ValueError(f"unsupported Lab 5 operation: {operation}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operation", choices=("initial", "remediated", "snapshot", "scan-count"), required=True)
    args = parser.parse_args()
    print(json.dumps(perform(args.operation), indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f"Lab 5 fixture operation failed: {exc}", file=sys.stderr)
        raise
