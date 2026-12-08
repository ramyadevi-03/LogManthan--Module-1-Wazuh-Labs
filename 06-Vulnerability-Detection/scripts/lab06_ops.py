"""Reusable Lab 6 package inventory and remediation operations."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any


LAB6_ROOT = "/opt/logmanthan-labs/lab06"


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, capture_output=True, text=True)


def inventory() -> dict[str, Any]:
    os_result = _run(["sh", "-c", "cat /etc/os-release"])
    os_data: dict[str, str] = {}
    for line in os_result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            os_data[key] = value.strip('"')
    package_names = ["openssl-libs", "openssl-fips-provider-latest", "curl-minimal", "libcurl-minimal",
                     "zlib", "python3", "python3-libs", "glibc", "glibc-common"]
    packages = []
    for name in package_names:
        try:
            output = _run([
                "rpm",
                "-q",
                name,
                "--queryformat",
                "%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}|%{VENDOR}",
            ]).stdout.strip()
            if output:
                for item in output.splitlines():
                    fields = item.split("|", 3)
                    if len(fields) == 4:
                        packages.append({
                            "name": fields[0],
                            "version": fields[1],
                            "architecture": fields[2],
                            "vendor": fields[3],
                        })
        except subprocess.CalledProcessError:
            packages.append({"name": name, "version": "not-installed", "architecture": "", "vendor": ""})
    return {
        "operating_system": os_data,
        "packages": packages,
    }


def set_vulnerable() -> dict[str, Any]:
    _run([
        "dnf",
        "-y",
        "downgrade",
        "curl-minimal-8.0.1-1.amzn2023.0.1",
        "libcurl-minimal-8.0.1-1.amzn2023.0.1",
    ])
    _run(["mkdir", "-p", LAB6_ROOT])
    _run(["sh", "-c", f"printf 'vulnerable\\n' > {LAB6_ROOT}/state.txt"])
    return {"state": "vulnerable", "inventory": inventory()}


def remediate() -> dict[str, Any]:
    _run([
        "dnf",
        "-y",
        "upgrade",
        "curl-minimal",
        "libcurl-minimal",
    ])
    _run(["mkdir", "-p", LAB6_ROOT])
    _run(["sh", "-c", f"printf 'remediated\\n' > {LAB6_ROOT}/state.txt"])
    return {"state": "remediated", "inventory": inventory()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operation", choices=("inventory", "vulnerable", "remediate"), required=True)
    args = parser.parse_args()
    if args.operation == "inventory":
        print(json.dumps(inventory(), sort_keys=True))
    elif args.operation == "vulnerable":
        print(json.dumps(set_vulnerable(), sort_keys=True))
    else:
        print(json.dumps(remediate(), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, RuntimeError) as exc:
        print(f"Lab 6 operation failed: {exc}", file=sys.stderr)
        raise
