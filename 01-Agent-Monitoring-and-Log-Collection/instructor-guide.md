# Instructor Guide: Agent Monitoring and Log Collection

## Lab setup

1. Read the repository [infrastructure guide](../docs/infrastructure.md) and `.env.example`.
2. Start the isolated Docker Compose stack on a host with Docker Engine (or Docker Desktop Linux engine) running:
   - Windows: `.\scripts\start.ps1` and `.\scripts\health.ps1`
   - Linux: `bash scripts/start.sh` and `bash scripts/health.sh`
3. Confirm agent `001` (`lab-linux-agent`) is Active in Wazuh.

## Demonstration procedure

1. Trigger one controlled SSH failure event into `/var/log/lab/auth.log`:
   - Windows: `.\01-Agent-Monitoring-and-Log-Collection\scripts\generate-lab-event.ps1`
   - Linux: `docker compose --env-file .env -f infrastructure/docker-compose.yml --profile tools run --rm event-generator`
2. Inspect the endpoint inventory (`lab-linux-agent`, agent `001`) and the resulting alert in the local Wazuh Dashboard (`https://localhost:9443`) or Manager API.

## Expected alerts and results

- The live Compose stack enrolled `lab-linux-agent` as agent `001` (Active, Wazuh `4.14.11`) and collected `/var/log/lab/auth.log`.
- The controlled test event (`Failed password for invalid user labuser from 192.0.2.44 port 42424 ssh2`) produces rule `5710`, severity `5`, description `sshd: Attempt to login using a non-existent user`.
- In synthetic student packs, each student scenario has three endpoints (two `connected`, one `disconnected`), deterministic IDs/RFC 1918 addresses, and explicit `synthetic_training_data` provenance.

## Student provisioning instructions

Generate single-lab development packs:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261204 --students 2
```

For reference-grounded Lab 1 scenarios, supply a sanitized Wazuh alert JSON file with `--reference-alert path\to\alert.json`. For full 6-lab cohorts, use `bash scripts/provision-students.sh`. Give students only their `datasets/generated/<student-id>/lab01/` (or `datasets/cohorts/<cohort-id>/students/<student-id>/lab01/`) files. Keep `answer_key_generator/keys/` instructor-only.

## Grading workflow

Grade a student's JSON submission from the repository root:

```powershell
python -m grading.grade --student-id student-001 --lab-id lab01 --answers path\to\submission.json
```

On Linux with cohort keys, use `bash scripts/grade-student.sh student-001 lab01 <cohort-id> <submission.json>`. Reports are written to `grading/reports/`.

## Troubleshooting

See [troubleshooting.md](troubleshooting.md) for Docker engine, Indexer `vm.max_map_count`, agent enrollment, alert delay, and key-lookup errors.

## Reset procedure

Lab 1 writes single-line append events to `/var/log/lab/auth.log` and has no mutable shared fixture state to reset (`bash scripts/reset-lab.sh` preserves alert history and Docker volumes).
