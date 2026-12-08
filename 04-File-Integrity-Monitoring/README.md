# Lab 4: File Integrity Monitoring

## Overview

Teach how Wazuh File Integrity Monitoring (FIM / `syscheck`) establishes a baseline and reports controlled file creation, content modification, deletion, permission changes, and ownership changes. Live exercises use the shared Wazuh `4.14.11` stack and Linux reference agent (`001`); student packs provide individualized synthetic scenarios based on verified Wazuh outputs.

## Learning objectives

- Explain how Wazuh `syscheck` baselines a monitored directory and detects real-time changes.
- Distinguish `added`, `modified`, and `deleted` FIM events and read their Wazuh rule IDs (`554`, `550`, `553`) and severities.
- Compare `size_before`/`size_after`, `sha256_before`/`sha256_after`, `perm_before`/`perm_after`, and `uid_before`/`uid_after`.
- Understand container `who-data` limitations when `auditctl` and elevated capabilities are absent.

## Lab prerequisites

- Completion of [Lab 1](../01-Agent-Monitoring-and-Log-Collection/README.md).
- Running shared Wazuh `4.14.11` stack (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `wazuh.agent`).

## Expected duration

Self-paced / instructor-paced (duration not formally benchmarked).

## Required infrastructure

- Shared Wazuh Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Persistent `lab04-files` Docker volume mounted at `/opt/logmanthan-labs/lab04/monitored` on `wazuh.agent`, configured via [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf) (excerpt in [`config/fim-config.xml`](config/fim-config.xml)).

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment/assessment.md)
- [Troubleshooting](troubleshooting.md)
- FIM config reference: [config/fim-config.xml](config/fim-config.xml)
- Sample files: [sample-data/samples/](sample-data/samples/)
- Verified evidence: [validation/verified-fim-alerts.json](validation/verified-fim-alerts.json), [validation/verified-indexed-alerts.json](validation/verified-indexed-alerts.json)
- Lab scripts: [scripts/](scripts/) (`validate-lab04.ps1`, `generate-lab04-event.ps1`, `reset-lab04.ps1`, `lab04_file_ops.py`, `lab04_capture.py`)

## Execution workflow

```powershell
.\scripts\health.ps1
.\04-File-Integrity-Monitoring\scripts\validate-lab04.ps1
.\04-File-Integrity-Monitoring\scripts\generate-lab04-event.ps1 -Operation create -RunId class-demo-01 -FileName lab04-class-demo-01-created.txt -Content "harmless training configuration`n"
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 2
python -m grading.grade --student-id lab04-student-001 --lab-id lab04 --answers path\to\submission.json
```

## Validation and reset instructions

- **Validation**: `.\04-File-Integrity-Monitoring\scripts\validate-lab04.ps1` performs uniquely named create, modify, delete, permission, ownership, and post-restart file operations, verifies Manager `alerts.json` and Indexer ingestion, and compares Wazuh hashes/sizes/metadata against independent snapshots.
- **Reset**: `.\04-File-Integrity-Monitoring\scripts\reset-lab04.ps1` (Windows) or `bash scripts/reset-lab.sh lab04 --confirm` (Linux) removes only `lab04-*` files beneath `/opt/logmanthan-labs/lab04/monitored`. It preserves Docker volumes and Manager/Indexer alert history (normal FIM deletion alerts may be produced).

## Expected outcomes

- Verified reference capture recorded 10 events in both Manager `alerts.json` and Indexer: 6 additions (`554` / level `5`), 3 modifications (`550` / level `7`), and 1 deletion (`553` / level `7`).
- Content hashes/sizes matched independent file measurements; permission (`rw-r--r--` -> `rw-------`) and UID/GID (`0` -> `65534`) metadata changes were observed.
- Real-time monitoring persisted across agent restart.

## Known limitations

- `who-data` user-process attribution is disabled because `wazuh.agent` is non-privileged and `auditctl` is absent.
- Live orchestration scripts in `scripts/` are PowerShell wrappers; on Linux, use `bash scripts/reset-lab.sh lab04 --confirm` or invoke `/lab04-file-ops.py` and `/lab-scripts/lab04_capture.py` inside the containers.
- Student packs (`scenario.json`, `fim-alerts.json`, `questions.json`) are synthetic projections, not per-student live agent alerts.

## Dependencies on shared components

- Compose stack and agent config: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf)
- Scenario, key, and grading modules: [`../scenario_generator/lab04.py`](../scenario_generator/lab04.py), [`../answer_key_generator/lab04.py`](../answer_key_generator/lab04.py), [`../grading/grade.py`](../grading/grade.py)
- Shared operations and docs: [`../scripts/`](../scripts/), [`../docs/infrastructure.md`](../docs/infrastructure.md)
