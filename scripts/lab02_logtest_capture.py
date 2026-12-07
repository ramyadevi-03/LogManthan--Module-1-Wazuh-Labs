"""Capture structured phases from Wazuh's native interactive logtest command."""

from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import termios
import time
from pathlib import Path
from typing import Any


LOGTEST = "/var/ossec/bin/wazuh-logtest"
PROMPT = b"Type one log per line"
ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
FIELD_LINE = re.compile(r"^\s*([A-Za-z0-9_.]+):\s*(.*?)\s*$")


def _read_until(fd: int, needle: bytes, timeout: float) -> bytes:
    output = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], min(0.25, deadline - time.monotonic()))
        if not ready:
            continue
        try:
            chunk = os.read(fd, 8192)
        except OSError:
            break
        if not chunk:
            break
        output.extend(chunk)
        if needle in output:
            return bytes(output)
    raise TimeoutError(f"Wazuh logtest did not emit {needle.decode(errors='replace')!r} in time")


def _read_log_response(fd: int, timeout: float = 15) -> bytes:
    output = bytearray()
    deadline = time.monotonic() + timeout
    last_data_at: float | None = None
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 8192)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
            last_data_at = time.monotonic()
        elif b"**Phase 2:" in output and last_data_at is not None and time.monotonic() - last_data_at >= 0.5:
            return bytes(output)
    if b"**Phase 2:" in output:
        return bytes(output)
    raise TimeoutError("Wazuh logtest returned no Phase 2 output")


def _parse_value(value: str) -> Any:
    try:
        return ast.literal_eval(value)
    except (SyntaxError, ValueError):
        return value.strip("'\"")


def _parse_transcript(text: str, sample_id: str, raw: str) -> dict[str, Any]:
    phases: dict[str, dict[str, Any]] = {"predecoder": {}, "decoder": {}, "rule": {}}
    current: str | None = None
    no_decoder_matched = False
    alert_generated = False
    phase_lines: list[str] = []
    recording_phases = False
    for line in text.splitlines():
        if line.startswith("**Phase 1:"):
            recording_phases = True
            current = "predecoder"
        elif line.startswith("**Phase 2:"):
            current = "decoder"
        elif line.startswith("**Phase 3:"):
            current = "rule"
        if "No decoder matched." in line:
            no_decoder_matched = True
        if recording_phases:
            phase_lines.append(line)
        if line.startswith("**Alert to be generated"):
            alert_generated = True
        elif recording_phases and current is not None:
            match = FIELD_LINE.match(line)
            if match:
                phases[current][match.group(1)] = _parse_value(match.group(2))
        if recording_phases and line.startswith("**Alert to be generated"):
            break
    decoder = phases["decoder"]
    return {
        "sample_id": sample_id,
        "raw": raw,
        "predecoder": phases["predecoder"],
        "decoder": decoder or None,
        "rule": phases["rule"] or None,
        "no_decoder_matched": no_decoder_matched,
        "alert_generated": alert_generated,
        "transcript": "\n".join(phase_lines).strip(),
    }


def capture_one(sample_id: str, raw: str) -> dict[str, Any]:
    if "\n" in raw or "\r" in raw:
        raise ValueError(f"{sample_id}: each sample must be a single log line")
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(LOGTEST, [LOGTEST])

    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 240, 0, 0))
        _read_until(fd, PROMPT, 90)
        os.write(fd, raw.encode("utf-8") + b"\n")
        response = _read_log_response(fd)
        os.write(fd, b"\x04")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited:
                break
            select.select([fd], [], [], 0.1)
        else:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        transcript = ANSI_ESCAPE.sub("", response.decode("utf-8", errors="replace")).replace("\r", "")
        result = _parse_transcript(transcript, sample_id, raw)
        if not result["predecoder"]:
            raise RuntimeError(f"{sample_id}: Wazuh logtest returned no Phase 1 output")
        return result
    except Exception:
        try:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass
        raise
    finally:
        os.close(fd)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("/lab02/sample-logs.json"))
    parser.add_argument("--output", type=Path, help="optional JSON destination inside the container")
    args = parser.parse_args()
    source = json.loads(args.input.read_text(encoding="utf-8"))
    samples = source.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("input file must contain a non-empty samples array")
    results = [capture_one(item["sample_id"], item["raw"]) for item in samples]
    version_result = subprocess.run(
        [LOGTEST, "-V"],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    version_lines = (version_result.stdout + version_result.stderr).strip().splitlines()
    if not version_lines:
        raise RuntimeError("Wazuh logtest did not report its version")
    version = next((line for line in version_lines if line.startswith("Wazuh v")), version_lines[0])
    payload = {
        "capture_kind": "native_wazuh_logtest",
        "wazuh_version": version,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "provenance": "actual Wazuh logtest output; sample logs are synthetic controlled inputs",
        "samples": results,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
