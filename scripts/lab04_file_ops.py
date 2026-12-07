"""Perform safe, uniquely named file operations in the Lab 4 agent volume."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any


MONITORED_DIR = Path("/opt/logmanthan-labs/lab04/monitored")
SAFE_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SAFE_SUFFIXES = {"created", "modify", "delete", "permissions", "owner", "restart"}


def _validate_run_id(run_id: str) -> None:
    if not SAFE_PART.fullmatch(run_id):
        raise ValueError("run ID contains invalid characters")


def _validated_path(run_id: str, file_name: str, required_suffix: str | None = None) -> Path:
    _validate_run_id(run_id)
    if not SAFE_PART.fullmatch(file_name):
        raise ValueError("file name contains invalid characters")
    prefix = f"lab04-{run_id}-"
    if not file_name.startswith(prefix):
        raise ValueError("file name must belong to this Lab 4 run")
    suffix = file_name[len(prefix):].split(".", 1)[0]
    if suffix not in SAFE_SUFFIXES:
        raise ValueError("file name uses an unsupported Lab 4 role")
    if required_suffix is not None and suffix != required_suffix:
        raise ValueError(f"{required_suffix} operation requires a '{required_suffix}' file")
    path = MONITORED_DIR / file_name
    if path.parent != MONITORED_DIR or path.is_symlink():
        raise ValueError("Lab 4 operations accept only regular top-level files")
    return path


def _snapshot(path: Path) -> dict[str, Any]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Lab 4 operations accept only regular files")
    content = path.read_bytes()
    return {
        "size_bytes": metadata.st_size,
        "permissions": stat.filemode(metadata.st_mode)[1:],
        "permissions_octal": format(stat.S_IMODE(metadata.st_mode), "04o"),
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
        "sha256": hashlib.sha256(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "md5": hashlib.md5(content).hexdigest(),
    }


def perform_operation(
    operation: str,
    run_id: str | None = None,
    file_name: str | None = None,
    content_base64: str | None = None,
) -> dict[str, Any]:
    if operation == "reset":
        removed: list[str] = []
        for path in MONITORED_DIR.iterdir():
            if path.name.startswith("lab04-") and (path.is_file() or path.is_symlink()):
                path.unlink()
                removed.append(path.name)
        return {
            "operation": "reset",
            "removed_files": sorted(removed),
            "path": str(MONITORED_DIR),
        }
    if run_id is None or file_name is None:
        raise ValueError("file operations require both run ID and file name")
    required_suffix = {
        "modify": "modify",
        "delete": "delete",
        "permissions": "permissions",
        "ownership": "owner",
    }.get(operation)
    path = _validated_path(run_id, file_name, required_suffix)
    MONITORED_DIR.mkdir(parents=True, exist_ok=True)
    before = _snapshot(path) if path.exists() else None
    if operation in {"create", "modify"}:
        if content_base64 is None:
            raise ValueError(f"{operation} requires base64-encoded content")
        try:
            content = base64.b64decode(content_base64, validate=True)
        except ValueError as exc:
            raise ValueError("content is not valid base64") from exc
        if operation == "create":
            with path.open("xb") as target:
                target.write(content)
        else:
            if before is None:
                raise ValueError("modify requires an existing Lab 4 file")
            path.write_bytes(content)
    elif operation == "delete":
        if before is None:
            raise ValueError("delete requires an existing disposable Lab 4 file")
        path.unlink()
    elif operation == "permissions":
        if before is None:
            raise ValueError("permissions requires an existing Lab 4 file")
        os.chmod(path, 0o600, follow_symlinks=False)
    elif operation == "ownership":
        if before is None:
            raise ValueError("ownership requires an existing Lab 4 file")
        os.chown(path, 65534, 65534, follow_symlinks=False)
    else:
        raise ValueError(f"unsupported Lab 4 operation: {operation}")
    after = _snapshot(path) if path.exists() else None
    return {
        "operation": operation,
        "run_id": run_id,
        "file_name": file_name,
        "path": str(path),
        "before": before,
        "after": after,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--operation",
        choices=("create", "modify", "delete", "permissions", "ownership", "reset"),
        required=True,
    )
    parser.add_argument("--run-id")
    parser.add_argument("--file-name")
    parser.add_argument("--content-base64")
    args = parser.parse_args()
    print(
        json.dumps(
            perform_operation(args.operation, args.run_id, args.file_name, args.content_base64),
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f"Lab 4 file operation failed: {exc}", file=sys.stderr)
        raise
