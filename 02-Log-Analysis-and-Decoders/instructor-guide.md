# Instructor Guide: Log Analysis and Decoders

## Lab setup

- Ensure the existing Docker Compose stack is running with the stored `.env` (`.\scripts\start.ps1` / `bash scripts/start.sh`).
- Confirm service health (`.\scripts\health.ps1` / `bash scripts/health.sh`) and verify Dashboard access on loopback `https://localhost:9443`.
- See [infrastructure notes](../docs/infrastructure.md) for host capacity and volume details.

## Demonstration procedure

1. Validate Manager config and run native `wazuh-logtest` against all seven sample cases:
   ```powershell
   .\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1
   ```
2. Trigger a controlled live custom event on `/var/log/lab/lab02/events.log` and confirm indexed ingestion:
   ```powershell
   .\02-Log-Analysis-and-Decoders\scripts\generate-lab02-event.ps1 -LogLine 'Dec 04 09:13:15 lab-linux-agent lmapp: user=labuser srcip=10.12.4.26 app=ledger action=login status=failed'
   .\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1 -RequireIndexedAlert
   ```
3. Walk students through the three Logtest phases (Raw -> Phase 1 Pre-decoding -> Phase 2 Decoder -> Phase 3 Rule) using [validation/verified-decoding-outputs.json](validation/verified-decoding-outputs.json).

## Expected alerts and results

- Built-ins: SSH (`sshd`, `5710`/5), sudo (`sudo`, `5403`/4), systemd (`systemd`, `40700`/0, no alert), Apache (`web-accesslog`, `31101`/5).
- Custom valid event: decoder `lm_lab02_custom_app_fields`, fields `srcuser`, `srcip`, `app`, `action`, `status`, rule `100210`/3.
- Negative cases: malformed custom line matches parent `lm_lab02_custom_app` only (no child fields, no alert); wrong program matches no custom decoder (fallback rule `1002`/2, no alert).

## Student provisioning instructions

Generate single-lab student packs:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 2
```

For full 6-lab cohorts, use `bash scripts/provision-students.sh`. Student packs are written under `datasets/generated/` or `datasets/cohorts/<cohort-id>/students/`; keys remain isolated under `answer_key_generator/keys/`.

## Grading workflow

```powershell
python -m grading.grade --student-id student-001 --lab-id lab02 --answers path\to\submission.json
```

On Linux with cohort keys, use `bash scripts/grade-student.sh student-001 lab02 <cohort-id> <submission.json>`.

## Troubleshooting

See [troubleshooting.md](troubleshooting.md) for `wazuh-logtest`, missing log file, Indexer, and key-mismatch guidance.

## Reset procedure

- Windows: `.\02-Log-Analysis-and-Decoders\scripts\reset-lab02.ps1`
- Linux: `bash scripts/reset-lab.sh lab02 --confirm`

Reset archives `/var/log/lab/lab02/events.log`, creates an empty replacement, and restarts only `wazuh.agent`. It preserves Docker volumes, alert history, Lab 1 data, and student files.
