# Lab 2: Log Analysis and Decoders

## Overview

Follow representative Linux authentication, service, web access, and custom application logs through Wazuh pre-decoding, decoder matching, field extraction, and rule evaluation. Live demonstrations use the shared Wazuh `4.14.11` stack; student-specific datasets are separate synthetic training material, not separate Wazuh agents.

## Learning objectives

- Identify timestamp, hostname, program name, and message in raw syslog records.
- Distinguish Wazuh pre-decoding from decoder field extraction and alert-rule evaluation.
- Recognize built-in SSH, sudo, systemd, and web access decoders.
- Read custom decoder fields and explain why malformed input does not match the child decoder.
- Relate an indexed alert to its agent, source log, decoder, extracted values, rule, and severity.

## Lab prerequisites

- Completion of [Lab 1](../01-Agent-Monitoring-and-Log-Collection/README.md).
- Running shared Wazuh `4.14.11` stack (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, `wazuh.agent`).

## Expected duration

Self-paced / instructor-paced (duration not formally benchmarked).

## Required infrastructure

- Shared Wazuh Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Mounted Lab 2 decoder/rule configs ([`config/custom_decoder.xml`](config/custom_decoder.xml), [`config/custom_rule.xml`](config/custom_rule.xml)) and log source `/var/log/lab/lab02/events.log`.

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment/assessment.md)
- [Troubleshooting](troubleshooting.md)
- Custom decoder & rule: [config/custom_decoder.xml](config/custom_decoder.xml), [config/custom_rule.xml](config/custom_rule.xml)
- Sample data: [sample-data/sample-logs.json](sample-data/sample-logs.json) and `.log` fixtures under [sample-data/samples/](sample-data/samples/)
- Verified evidence: [validation/verified-decoding-outputs.json](validation/verified-decoding-outputs.json)
- Lab scripts: [scripts/](scripts/) (`validate-lab02.ps1`, `generate-lab02-event.ps1`, `reset-lab02.ps1`, `lab02_logtest_capture.py`, `lab02_indexer_check.py`)

## Execution workflow

From the repository root in PowerShell, with the existing `.env` and running stack:

```powershell
.\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1
.\02-Log-Analysis-and-Decoders\scripts\generate-lab02-event.ps1 -LogLine 'Dec 04 09:13:15 lab-linux-agent lmapp: user=labuser srcip=10.12.4.26 app=ledger action=login status=failed'
.\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1 -RequireIndexedAlert
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 2
python -m grading.grade --student-id student-001 --lab-id lab02 --answers path\to\submission.json
```

## Validation and reset instructions

- **Validation**: `.\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1` runs `wazuh-analysisd -t` and native `wazuh-logtest` across all 7 fixture cases (built-in, custom positive, malformed parent-only, and wrong-program negative). Add `-RequireIndexedAlert` to verify live Indexer ingestion.
- **Reset**: `.\02-Log-Analysis-and-Decoders\scripts\reset-lab02.ps1` (Windows) or `bash scripts/reset-lab.sh lab02 --confirm` (Linux) archives `/var/log/lab/lab02/events.log`, creates an empty replacement, and restarts only `wazuh.agent`, preserving Docker volumes and Lab 1 data.

## Expected outcomes

| Input | Decoder | Extracted examples | Rule / level | Alert |
|---|---|---|---|---|
| SSH authentication failure | `sshd` | `srcip`, `srcuser` | `5710` / `5` | yes |
| sudo command | `sudo` | `srcuser`, `dstuser`, `command`, `pwd`, `tty` | `5403` / `4` | yes |
| systemd service message | `systemd` | Decoder name only | `40700` / `0` | no |
| Apache access log with HTTP 401 | `web-accesslog` | `id=401`, `protocol=GET`, `srcip`, `url` | `31101` / `5` | yes |
| Valid Lab 2 app message | `lm_lab02_custom_app_fields` | `srcuser`, `srcip`, `app`, `action`, `status` | `100210` / `3` | yes |
| Missing required custom field | Parent only: `lm_lab02_custom_app` | no child fields | none | no |
| Wrong program name | no decoder | none | `1002` / `2` fallback | no |

## Known limitations

- Native Logtest and Indexer validation scripts in `scripts/` are PowerShell orchestration wrappers around container Python helpers; Linux operators can run `bash scripts/reset-lab.sh lab02 --confirm` and `bash scripts/validate-labs.sh` or invoke the mounted `/lab-scripts/lab02_*.py` helpers directly inside `wazuh.manager`.
- Student packs (`decoded-outputs.json`, `scenario.json`, `questions.json`) are synthetic training records derived from verified reference behavior, not per-student live Wazuh ingestion.

## Dependencies on shared components

- Compose mounts and ruleset directories: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../infrastructure/wazuh-manager/config/wazuh_manager.conf`](../infrastructure/wazuh-manager/config/wazuh_manager.conf)
- Shared scenario/key/grading code: [`../scenario_generator/lab02.py`](../scenario_generator/lab02.py), [`../answer_key_generator/lab02.py`](../answer_key_generator/lab02.py), [`../grading/grade.py`](../grading/grade.py)
- Shared scripts and docs: [`../scripts/`](../scripts/), [`../docs/infrastructure.md`](../docs/infrastructure.md)
