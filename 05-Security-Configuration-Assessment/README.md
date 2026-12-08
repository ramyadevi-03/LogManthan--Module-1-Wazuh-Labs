# Lab 5: Security Configuration Assessment

## Overview

Introduce Wazuh Security Configuration Assessment (SCA) using training-only configuration fixtures on the shared reference agent (`001`). Students inspect a custom 10-check policy (`logmanthan_lab05_sca_v1`), interpret an initial baseline, remediate controlled sample files, and compare the post-remediation scan improvement from 20% to 100%.

## Learning objectives

- Explain how Wazuh SCA evaluates `all`, `any`, and `none` policy conditions.
- Interpret policy summary scores (`passed / total * 100`) and individual check states (`passed`, `failed`, `not applicable`).
- Distinguish authoritative current SCA API state from historical scan-change alerts (`19010`, `19011`).
- Remediate controlled configuration fixtures and verify score improvement upon rescanning.

## Lab prerequisites

- Completion of [Lab 1](../01-Agent-Monitoring-and-Log-Collection/README.md).
- Running shared Wazuh `4.14.11` stack (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `wazuh.agent`).

## Expected duration

Self-paced / instructor-paced (duration not formally benchmarked).

## Required infrastructure

- Shared Wazuh Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Mounted policy [`config/lab05_training.yml`](config/lab05_training.yml), controlled fixtures under [`sample-data/fixtures/`](sample-data/fixtures/), and persistent `lab05-data` Docker volume at `/opt/logmanthan-labs/lab05/live/`.

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment/assessment.md)
- [Troubleshooting](troubleshooting.md)
- [Built-in CIS policy reference](built-in-policy-reference.md)
- Custom policy: [config/lab05_training.yml](config/lab05_training.yml)
- Sample fixtures: [sample-data/fixtures/initial/](sample-data/fixtures/initial/) and [sample-data/fixtures/remediated/](sample-data/fixtures/remediated/)
- Verified evidence: [validation/verified-initial-assessment.json](validation/verified-initial-assessment.json), [validation/verified-post-remediation-assessment.json](validation/verified-post-remediation-assessment.json), [validation/verified-sca-comparison.json](validation/verified-sca-comparison.json), [validation/verified-sca-alerts.json](validation/verified-sca-alerts.json), [validation/verified-built-in-policy-check.json](validation/verified-built-in-policy-check.json)
- Lab scripts: [scripts/](scripts/) (`validate-lab05.ps1`, `generate-lab05-event.ps1`, `remediate-lab05.ps1`, `reset-lab05.ps1`, `lab05_ops.py`, `lab05_capture.py`)

## Execution workflow

```powershell
.\scripts\health.ps1
.\05-Security-Configuration-Assessment\scripts\validate-lab05.ps1 -WaitSeconds 240
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2
python -m grading.grade --student-id lab05-student-001 --lab-id lab05 --answers path\to\submission.json
```

## Validation and reset instructions

- **Validation**: `.\05-Security-Configuration-Assessment\scripts\validate-lab05.ps1 -WaitSeconds 240` applies the initial insecure fixture, triggers an agent SCA rescan, queries the authenticated Manager API and Indexer, applies the remediated fixture, rescans, and verifies the 20% -> 100% transition.
- **Reset**: `.\05-Security-Configuration-Assessment\scripts\reset-lab05.ps1` (Windows) or `bash scripts/reset-lab.sh lab05 --confirm` (Linux) restores only `/opt/logmanthan-labs/lab05/live/` to the initial fixture state and restarts `wazuh.agent`, preserving Docker volumes and alert history.

## Expected outcomes

| Phase | Passed | Failed | Not applicable | Score |
|---|---:|---:|---:|---:|
| Initial training configuration | 2 | 8 | 0 | 20% |
| Remediated training configuration | 10 | 0 | 0 | 100% |

- 8 failed checks transitioned to passed (+80 percentage points).
- Correlated scan alerts: initial scan (`132738330`) produced 8 rule `19011` (level 9) alerts; remediated scan (`1230083220`) produced 8 rule `19010` (level 3) alerts.

## Known limitations

- Remote command checks (`c:`) are not used; checks evaluate only controlled fixture files under `/opt/logmanthan-labs/lab05/live/`.
- Built-in container CIS checks requiring host utilities (e.g., check `31139` calling `sshd -T`) return `not applicable` inside the minimal agent container.
- Student packs (`scenario.json`, `assessment-results.json`, `questions.json`) are synthetic datasets derived from the verified reference captures.

## Dependencies on shared components

- Compose stack and agent config: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf)
- Scenario, key, and grading modules: [`../scenario_generator/lab05.py`](../scenario_generator/lab05.py), [`../answer_key_generator/lab05.py`](../answer_key_generator/lab05.py), [`../grading/grade.py`](../grading/grade.py)
- Shared operations and docs: [`../scripts/`](../scripts/), [`../docs/infrastructure.md`](../docs/infrastructure.md)
