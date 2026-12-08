# Lab 3: Rules and Alert Generation

## Overview

Evaluate decoded events with Wazuh rules, assign severity levels, verify level-0 suppression, and validate frequency-based and source-based correlation. Live demonstrations use the shared Wazuh `4.14.11` stack and the Lab 2 custom application decoder (`lm_lab02_custom_app_fields`); student packs use deterministic synthetic data derived from verified native outputs.

## Learning objectives

- Explain how Wazuh rules evaluate pre-decoded and decoded fields.
- Distinguish level-0 informational/parent matches from alert-generating rules.
- Implement and trace parent/child rule hierarchies (`100310`–`100314`).
- Validate frequency and timeframe correlation (`100315`, `frequency="4"`, `timeframe="60"`, `<same_source_ip />`) using positive and negative scenarios.

## Lab prerequisites

- Completion of [Lab 1](../01-Agent-Monitoring-and-Log-Collection/README.md) and [Lab 2](../02-Log-Analysis-and-Decoders/README.md) (depends on Lab 2's `lm_lab02_custom_app_fields` decoder and rule `100210`).
- Running shared Wazuh `4.14.11` stack.

## Expected duration

Self-paced / instructor-paced (duration not formally benchmarked).

## Required infrastructure

- Shared Wazuh Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Mounted Lab 2 decoder/rule ([`../02-Log-Analysis-and-Decoders/config/custom_decoder.xml`](../02-Log-Analysis-and-Decoders/config/custom_decoder.xml), [`../02-Log-Analysis-and-Decoders/config/custom_rule.xml`](../02-Log-Analysis-and-Decoders/config/custom_rule.xml)) and Lab 3 rule tree ([`config/custom_rules.xml`](config/custom_rules.xml)).

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment/assessment.md)
- [Troubleshooting](troubleshooting.md)
- Rule config: [config/custom_rules.xml](config/custom_rules.xml)
- Sample data: [sample-data/rule-test-inputs.json](sample-data/rule-test-inputs.json) and `.log` samples under [sample-data/samples/](sample-data/samples/)
- Verified evidence: [validation/verified-rule-testing-outputs.json](validation/verified-rule-testing-outputs.json), [validation/verified-builtin-rules.json](validation/verified-builtin-rules.json), [validation/verified-indexed-alerts.json](validation/verified-indexed-alerts.json)
- Lab scripts: [scripts/](scripts/) (`validate-lab03.ps1`, `generate-lab03-event.ps1`, `reset-lab03.ps1`, `lab03_logtest_capture.py`, `lab03_capture_builtin_rules.py`, `lab03_indexer_check.py`)

## Execution workflow

```powershell
.\scripts\health.ps1
.\03-Rules-and-Alert-Generation\scripts\validate-lab03.ps1
python -m scenario_generator.generate --student-id lab03-student-101 --lab-id lab03 --seed 20261204 --students 2
python -m grading.grade --student-id lab03-student-101 --lab-id lab03 --answers path\to\submission.json
```

## Validation and reset instructions

- **Validation**: `.\03-Rules-and-Alert-Generation\scripts\validate-lab03.ps1` verifies Manager configuration (`wazuh-analysisd -t`) and executes native `wazuh-logtest` sessions covering built-ins, custom child rules, malformed input, below-threshold (3 events), at-threshold (4 events), different-source separation, and outside-timeframe (63s total delay). Add `-RequireLiveAlert -SourceIp <ip> -Username <user>` after generating live events to verify Manager `alerts.json` and Indexer ingestion.
- **Reset**: `.\03-Rules-and-Alert-Generation\scripts\reset-lab03.ps1` (Windows) or `bash scripts/reset-lab.sh lab03 --confirm` (Linux) archives and clears only `/var/log/lab/lab03/events.log` and restarts `wazuh.agent`, preserving alert history and Docker volumes.

## Expected outcomes

- Built-ins: SSH `5710`/5, sudo `5403`/4, systemd `40700`/0 (no alert), web `31101`/5.
- Custom rule hierarchy (`app` matching `^lab03-`): parent `100310`/0, failed login `100311`/5, access denied `100312`/7, config change `100313`/8, routine health `100314`/0 (no alert), and frequency correlation `100315`/10 (1 alert on 4th same-source failure within 60s).
- Negative/control sequences (3 failures, 2+2 different sources, 4 failures over 63s) produce zero `100315` matches.

## Known limitations

- Native Logtest and live-alert orchestration scripts in `scripts/` are PowerShell wrappers; Linux operators can invoke `bash scripts/reset-lab.sh lab03 --confirm`, `bash scripts/validate-labs.sh`, or `/lab-scripts/lab03_*.py` inside `wazuh.manager`.
- Student packs contain 15 synthetic questions and expected outputs; students do not have individual live Wazuh agents.

## Dependencies on shared components

- Upstream decoder/rule: [`../02-Log-Analysis-and-Decoders/config/custom_decoder.xml`](../02-Log-Analysis-and-Decoders/config/custom_decoder.xml), [`../02-Log-Analysis-and-Decoders/config/custom_rule.xml`](../02-Log-Analysis-and-Decoders/config/custom_rule.xml)
- Compose stack and shared scripts: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../scripts/`](../scripts/)
- Scenario, key, and grading modules: [`../scenario_generator/lab03.py`](../scenario_generator/lab03.py), [`../answer_key_generator/lab03.py`](../answer_key_generator/lab03.py), [`../grading/grade.py`](../grading/grade.py)
