# Instructor Guide: Lab 2

## Prerequisites

- The existing Docker Compose project is running with the stored `.env`; do not recreate credentials.
- Manager, Indexer, Dashboard, and reference agent use the pinned Wazuh `4.14.11` images.
- Dashboard is loopback-only at `https://localhost:9443`.
- The host has enough resources for the Wazuh single-node stack; see [infrastructure notes](../../docs/infrastructure.md).

## Prepare and validate

From the repository root:

```powershell
.\scripts\health.ps1
.\scripts\validate-lab02.ps1
python -m unittest discover -s tests -v
```

For a complete live check after at least one event has been written:

```powershell
.\scripts\validate-lab02.ps1 -RequireIndexedAlert
```

The script invokes the native `wazuh-logtest` in the manager container and validates all seven sample cases against their verified decoder names. The optional Indexer check confirms an alert from the Lab 2 log location with decoder `lm_lab02_custom_app_fields`, rule `100210`, and all five custom fields.

Generate two student-specific practice packs:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 2
```

The student-facing files are under `datasets/generated/student-001/lab02/` and `student-002/lab02/`; keys remain under `answer_key_generator/keys/<student-id>/lab02/`. For a 50-student run, set both `--output` and `--answer-keys` to distinct temporary paths so neither existing student data nor instructor keys are overwritten.

## Demonstrate actual event ingestion

Create the Lab 2 log file before the agent begins watching it. The event script does this safely on the first run, restarts only the reference agent when necessary, and never modifies Lab 1's `/var/log/lab/auth.log`:

```powershell
.\scripts\generate-lab02-event.ps1 -LogLine 'Dec 04 09:13:15 lab-linux-agent lmapp: user=labuser srcip=10.12.4.26 app=ledger action=login status=failed'
.\scripts\validate-lab02.ps1 -RequireIndexedAlert
```

The verified reference event was collected from `/var/log/lab/lab02/events.log` by agent `001` (`lab-linux-agent`) and indexed with `srcuser=labuser`, `srcip=10.12.4.26`, `app=ledger`, `action=login`, `status=failed`, decoder `lm_lab02_custom_app_fields`, and rule `100210` at level `3`. This is a controlled lab message, not a real authentication attempt.

## Teach the three stages

1. **Raw event**: original single log line.
2. **Pre-decoding**: timestamp, hostname, and program name extracted from the syslog envelope.
3. **Decoder and rule processing**: decoder-specific fields, then a rule match (which may be level 0 and not produce an alert).

The committed reference output was captured directly from the Wazuh 4.14.11 `wazuh-logtest` utility. It distinguishes the built-in decoder outputs, the custom child decoder, malformed input matching only the parent, and wrong-program input matching no decoder.

## Reset only Lab 2 input

```powershell
.\scripts\reset-lab02.ps1
```

This archives the current Lab 2 event file in the agent's persistent lab log directory, creates an empty replacement, and restarts the reference agent. It does not remove any Docker resource, Lab 1 data, generated student files, or answer keys.

## Expected outcomes

See the decoder/rule table in [README.md](README.md) and actual phase transcripts in [verified-decoding-outputs.json](verified-decoding-outputs.json). The systemd rule level is `0`, so the event is decoded but not alerting. The custom rule `100210` is the smallest companion alert rule needed to verify indexed extraction; broader rule authoring is out of scope.
