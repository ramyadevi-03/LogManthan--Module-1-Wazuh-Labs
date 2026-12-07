# Lab 5: Security Configuration Assessment

This lab introduces Wazuh Security Configuration Assessment (SCA) using **training-only configuration fixtures** on the existing reference agent. It does not configure or assess the Windows host, Docker host, SSH service, or a real application.

## What students will do

Students inspect the policy and its checks, interpret an initial mixture of passed and failed controls, remediate controlled sample files, and compare the next assessment. They learn how the `all`, `any`, and `none` check conditions work and how the SCA score is calculated.

## Reference environment

- Wazuh 4.14.11, existing shared Manager, Indexer, Dashboard and reference agent `001`.
- The reference agent runs Amazon Linux 2023 in a Docker container. The active built-in policy is `cis_amazon_linux_2023`.
- The custom Lab 5 policy is [lab05_training.yml](policy/lab05_training.yml), policy ID `logmanthan_lab05_sca_v1`; it has ten checks, IDs `105501`–`105510`.
- All custom checks read only fixtures under `/opt/logmanthan-labs/lab05/live/`, backed by the dedicated `lab05-data` Docker volume.
- SCA does not use remote command checks. Its scan-on-start setting is enabled and a 12-hour scan interval is configured; restarting the reference agent triggers a reproducible scan.

## Run the reference exercise

From the repository root in PowerShell:

```powershell
.\scripts\health.ps1
.\scripts\validate-lab05.ps1 -WaitSeconds 240
```

The validation script restores the insecure training fixture, waits for a new native SCA assessment, records authenticated Manager API results and scan-correlated alerts, applies the remediated fixture, and captures the second assessment. Use `.\scripts\reset-lab05.ps1` to return the dedicated fixture volume to the initial state. Reset does not delete alert history, volumes, or data belonging to other labs.

For manual state changes and a scan:

```powershell
.\scripts\generate-lab05-event.ps1 -State initial
.\scripts\generate-lab05-event.ps1 -State remediated
```

## Verified reference results

The saved captures in this directory are actual responses from Wazuh 4.14.11, not generated student data:

| Phase | Passed | Failed | Not applicable | Score |
|---|---:|---:|---:|---:|
| Initial training configuration | 2 | 8 | 0 | 20% |
| Remediated training configuration | 10 | 0 | 0 | 100% |

Eight failed checks transitioned to passed. The Wazuh API score equals `passed / total checks * 100`; therefore the verified improvement is 80 percentage points. See [verified-sca-comparison.json](verified-sca-comparison.json), [verified-initial-assessment.json](verified-initial-assessment.json), and [verified-post-remediation-assessment.json](verified-post-remediation-assessment.json).

`verified-sca-alerts.json` contains actual Manager/Indexer alert records correlated by scan ID. The initial scan (`132738330`) produced eight indexed check-change alerts under rule `19011`, level 9; the remediated scan (`1230083220`) produced eight under rule `19010`, level 3. SCA alert history records changes; it is not the authoritative current assessment. Query the Wazuh API for current policy/check state. See [built-in-policy-reference.md](built-in-policy-reference.md) for a representative built-in CIS policy check and its observed container limitation.

## Student packs and grading

Generate two reproducible student packs and place instructor keys separately:

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2 --output datasets/generated --answer-keys answer_key_generator/keys
```

Student scenarios and questions are synthetic and are derived from the verified reference policy and results. The scenario JSON records that distinction. Student-facing output does not contain answer keys. The ignored `answer_key_generator/keys/` directory contains instructor-only keys.

For the task directions and grading scope, see [student-guide.md](student-guide.md), [instructor-guide.md](instructor-guide.md), and [assessment.md](assessment.md). More detail is in [technical-design.md](technical-design.md) and [troubleshooting.md](troubleshooting.md).
