"""Capture ordered Wazuh Logtest sessions, preserving frequency-rule state."""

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
LIST_RULE_FIELDS = {
    "gdpr",
    "gpg13",
    "groups",
    "hipaa",
    "mitre.id",
    "mitre.tactic",
    "mitre.technique",
    "nist_800_53",
    "pci_dss",
    "tsc",
}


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
    raise TimeoutError(f"Wazuh logtest did not emit {needle.decode(errors='replace')!r}")


def _read_response(fd: int, timeout: float = 15) -> bytes:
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


def _value(value: str) -> Any:
    try:
        return ast.literal_eval(value)
    except (SyntaxError, ValueError):
        return value.strip("'\"")


def _parse_transcript(text: str, event: dict[str, str]) -> dict[str, Any]:
    phases: dict[str, dict[str, Any]] = {"predecoder": {}, "decoder": {}, "rule": {}}
    phase: str | None = None
    recording = False
    transcript: list[str] = []
    no_decoder_matched = False
    alert_generated = False
    for line in text.splitlines():
        if line.startswith("**Phase 1:"):
            recording = True
            phase = "predecoder"
        elif line.startswith("**Phase 2:"):
            phase = "decoder"
        elif line.startswith("**Phase 3:"):
            phase = "rule"
        if "No decoder matched." in line:
            no_decoder_matched = True
        if recording:
            transcript.append(line)
        if line.startswith("**Alert to be generated"):
            alert_generated = True
        elif recording and phase is not None:
            match = FIELD_LINE.match(line)
            if match:
                key, value = match.groups()
                parsed_value = _value(value)
                if phase == "rule" and key in LIST_RULE_FIELDS and isinstance(parsed_value, str):
                    try:
                        parsed_value = ast.literal_eval(parsed_value)
                    except (SyntaxError, ValueError):
                        pass
                phases[phase][key] = parsed_value
        if recording and line.startswith("**Alert to be generated"):
            break
    if not phases["predecoder"]:
        raise RuntimeError(f"{event['event_id']}: Wazuh logtest returned no Phase 1 output")
    return {
        "event_id": event["event_id"],
        "raw": event["raw"],
        "delay_before_seconds": event.get("delay_before_seconds", 0),
        "predecoder": phases["predecoder"],
        "decoder": phases["decoder"] or None,
        "rule": phases["rule"] or None,
        "no_decoder_matched": no_decoder_matched,
        "alert_generated": alert_generated,
        "transcript": "\n".join(transcript).strip(),
    }


def capture_session(session: dict[str, Any]) -> dict[str, Any]:
    events = session.get("events")
    if not isinstance(events, list) or not events:
        raise ValueError(f"{session.get('session_id', 'session')}: events must be a non-empty list")
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("raw"), str) or not event.get("event_id"):
            raise ValueError("each event needs an event_id and raw log line")
        if "\n" in event["raw"] or "\r" in event["raw"]:
            raise ValueError(f"{event['event_id']}: log input must be a single line")
        delay = event.get("delay_before_seconds", 0)
        if not isinstance(delay, (int, float)) or isinstance(delay, bool) or not 0 <= delay <= 120:
            raise ValueError(f"{event['event_id']}: delay_before_seconds must be between 0 and 120")

    pid, fd = pty.fork()
    if pid == 0:
        os.execv(LOGTEST, [LOGTEST])
    results = []
    reaped = False
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 240, 0, 0))
        _read_until(fd, PROMPT, 90)
        for event in events:
            delay = event.get("delay_before_seconds", 0)
            if delay:
                time.sleep(delay)
            os.write(fd, event["raw"].encode("utf-8") + b"\n")
            response = _read_response(fd)
            clean = ANSI_ESCAPE.sub("", response.decode("utf-8", errors="replace")).replace("\r", "")
            results.append(_parse_transcript(clean, event))
        os.write(fd, b"\x04")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited:
                reaped = True
                break
            select.select([fd], [], [], 0.1)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            reaped = True
    finally:
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        os.close(fd)
    return {"session_id": session["session_id"], "events": results}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("/lab03/rule-test-inputs.json"))
    parser.add_argument("--output", type=Path, help="optional JSON destination")
    args = parser.parse_args()
    source = json.loads(args.input.read_text(encoding="utf-8"))
    sessions = source.get("sessions")
    if not isinstance(sessions, list) or not sessions:
        raise ValueError("input file must contain a non-empty sessions array")
    results = [capture_session(session) for session in sessions]
    version_result = subprocess.run([LOGTEST, "-V"], check=True, capture_output=True, text=True, timeout=15)
    version_lines = (version_result.stdout + version_result.stderr).strip().splitlines()
    version = next((line for line in version_lines if line.startswith("Wazuh v")), None)
    if version is None:
        raise RuntimeError("Wazuh logtest did not report its version")
    payload = {
        "capture_kind": "native_wazuh_logtest_sessions",
        "wazuh_version": version,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "provenance": "actual Wazuh Logtest output from controlled synthetic event sequences",
        "sessions": results,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
