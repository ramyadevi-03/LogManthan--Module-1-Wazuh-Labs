# Lab 1: Agent Monitoring and Log Collection

## Overview

Investigate endpoint inventory, agent connectivity, log-source configuration, and a controlled SSH authentication-failure alert. The local Docker Compose stack runs one shared Wazuh `4.14.11` Linux reference agent (`001`, `lab-linux-agent`). Student-specific exercises use separate, explicitly synthetic training datasets rather than per-student Wazuh agents.

## Learning objectives

- Explain the role of a Wazuh agent and manager.
- Read endpoint name, agent ID, operating system, and connection status.
- Identify a configured log source and trace an event to its endpoint.
- Read the Wazuh rule ID and severity from an alert.

## Lab prerequisites

- Shared Wazuh `4.14.11` Docker Compose stack configured with `.env` and TLS certificates (`../infrastructure/docker-compose.yml`).
- Python 3.10+ (or the pinned `tools` Docker image) for offline scenario generation and grading.

## Expected duration

Self-paced / instructor-paced (duration not formally benchmarked).

## Required infrastructure

- **Shared services**: `wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, and `wazuh.agent` (`001`, `lab-linux-agent`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- **On-demand utility**: `event-generator` (`tools` Compose profile) to write one controlled SSH failure line to `/var/log/lab/auth.log`.

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment/assessment.md)
- [Troubleshooting](troubleshooting.md)
- [Event generator script (PowerShell)](scripts/generate-lab-event.ps1)

## Execution workflow

1. Start and verify the shared stack from the repository root:
   - Windows: `.\scripts\start.ps1` and `.\scripts\health.ps1`
   - Linux: `bash scripts/start.sh` and `bash scripts/health.sh`
2. Trigger one controlled SSH failure event (instructor demonstration on Windows):
   ```powershell
   .\01-Agent-Monitoring-and-Log-Collection\scripts\generate-lab-event.ps1
   ```
   On Linux, invoke the `tools` profile event generator directly:
   ```bash
   docker compose --env-file .env -f infrastructure/docker-compose.yml --profile tools run --rm event-generator
   ```
3. Generate or provision student packs and grade submissions using the shared utilities:
   ```powershell
   python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261203 --students 2
   python -m grading.grade --student-id student-001 --lab-id lab01 --answers path\to\submission.json
   ```

## Validation and reset instructions

- **Validation**: Verify stack health (`.\scripts\health.ps1` / `bash scripts/health.sh`), confirm agent `001` is Active, and run the automated regression suite (`python -m unittest discover -s tests -v` or `bash scripts/validate-labs.sh`).
- **Reset**: Lab 1 has no mutable shared state requiring reset; `bash scripts/reset-lab.sh` intentionally rejects `lab01` while preserving alert history and Docker volumes.

## Expected outcomes

- Live Compose validation enrolled agent `001` (`lab-linux-agent`) and collected a benign SSH authentication-failure event from `/var/log/lab/auth.log` using documentation address `192.0.2.44`, generating and indexing Wazuh rule `5710` at severity `5`.
- Each generated student pack in `datasets/generated/<student-id>/lab01/` (or `datasets/cohorts/<cohort-id>/students/<student-id>/lab01/`) contains `scenario.json`, `questions.json`, and `assessment-metadata.json`, labelled `synthetic_training_data`. Answer keys remain isolated under `answer_key_generator/keys/`.

## Known limitations

- Individual students do not receive separate live Wazuh agents, VMs, or Dashboard logins; student investigation uses generated JSON datasets.
- Generated JSON packs are not ingested into Wazuh or LogManthan without a future integration adapter.

## Dependencies on shared components

- Compose stack and agent config: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf), [`../infrastructure/wazuh-manager/config/wazuh_manager.conf`](../infrastructure/wazuh-manager/config/wazuh_manager.conf)
- Dataset schema: [`../datasets/templates/lab01.schema.json`](../datasets/templates/lab01.schema.json)
- Shared scenario/cohort/grading modules: [`../scenario_generator/`](../scenario_generator/), [`../answer_key_generator/`](../answer_key_generator/), [`../grading/grade.py`](../grading/grade.py)
- Shared operations and docs: [`../scripts/`](../scripts/), [`../docs/infrastructure.md`](../docs/infrastructure.md), [`../docs/student-provisioning-guide.md`](../docs/student-provisioning-guide.md)
