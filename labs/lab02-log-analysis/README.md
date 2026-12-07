# Lab 2: Log Analysis and Decoders

## Overview

Follow representative Linux authentication, service, web access, and custom application logs through Wazuh pre-decoding, decoder matching, field extraction, and rule evaluation. Exercises use one shared development Wazuh stack; student-specific datasets are separate synthetic training material, not separate Wazuh agents.

## Learning objectives

- Identify timestamp, hostname, program name, and message in raw syslog records.
- Distinguish Wazuh pre-decoding from decoder field extraction and alert-rule evaluation.
- Recognize built-in SSH, sudo, systemd, and web access decoders.
- Read custom decoder fields and explain why malformed input does not match the child decoder.
- Relate an indexed alert to its agent, source log, decoder, extracted values, rule, and severity.

## Materials

- [Student guide](student-guide.md)
- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Assessment](assessment.md)
- [Troubleshooting](troubleshooting.md)
- [Sample logs](sample-logs.json) and individual `.log` files under `samples/`
- [Verified native Wazuh Logtest output](verified-decoding-outputs.json)
- [Custom decoder](custom_decoder.xml) and narrow companion rule [custom_rule.xml](custom_rule.xml)

The JSON capture contains actual native Wazuh 4.14.11 Logtest output for controlled sample inputs. Generated student logs and expected outputs are synthetic and explicitly labelled; they are not copies of those captured records. A separate real reference-agent event was collected from `/var/log/lab/lab02/events.log` and indexed with decoder `lm_lab02_custom_app_fields`, rule `100210`, and level `3`.

## Run locally

From the repository root in PowerShell, with the existing `.env` and stack:

```powershell
.\scripts\validate-lab02.ps1
.\scripts\validate-lab02.ps1 -RequireIndexedAlert
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 2
python -m grading.grade --student-id student-001 --lab-id lab02 --answers path\to\submission.json
```

The first validation runs the manager config check and native Logtest against all seven fixture cases. The optional switch additionally checks that a custom-decoder alert is indexed. For clean cohort-size validation, use a temporary `--output` and `--answer-keys` as described in the root README. Lab 2 event rotation archives only its own event file and does not delete Docker volumes or Lab 1 data.

## Verified decoder outcomes

| Input | Decoder | Extracted examples | Rule / level | Alert |
|---|---|---|---|---|
| SSH authentication failure | `sshd` | `srcip`, `srcuser` | `5710` / `5` | yes |
| sudo command | `sudo` | `srcuser`, `dstuser`, `command`, `pwd`, `tty` | `5403` / `4` | yes |
| systemd service message | `systemd` | Decoder name only | `40700` / `0` | no |
| Apache access log with HTTP 401 | `web-accesslog` | `id=401`, `protocol=GET`, `srcip`, `url` | `31101` / `5` | yes |
| Valid Lab 2 app message | `lm_lab02_custom_app_fields` | `srcuser`, `srcip`, `app`, `action`, `status` | `100210` / `3` | yes |
| Missing required custom field | Parent only: `lm_lab02_custom_app` | no child fields | none | no |
| Wrong program name | no decoder | none | `1002` / `2` fallback | no |

Lab 2's companion rule is deliberately scoped to the custom child decoder. No built-in decoders or broad detection rules are changed.
