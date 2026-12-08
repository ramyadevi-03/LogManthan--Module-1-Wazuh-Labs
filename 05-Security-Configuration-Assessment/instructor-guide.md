# Instructor Guide: Security Configuration Assessment

## Lab setup

- Reuse the existing Wazuh `4.14.11` Manager, Indexer, Dashboard, and reference agent (`001`). Confirm service health with `.\scripts\health.ps1` (or `bash scripts/health.sh`).
- The custom policy [`config/lab05_training.yml`](config/lab05_training.yml) (`logmanthan_lab05_sca_v1`) evaluates only controlled fixtures under `/opt/logmanthan-labs/lab05/live/` in the `lab05-data` Docker volume.

## Demonstration procedure

1. Run the automated before/after validation:
   ```powershell
   .\05-Security-Configuration-Assessment\scripts\validate-lab05.ps1 -WaitSeconds 240
   ```
   Or step manually:
   ```powershell
   .\05-Security-Configuration-Assessment\scripts\generate-lab05-event.ps1 -State initial
   .\05-Security-Configuration-Assessment\scripts\remediate-lab05.ps1
   ```
2. Review the 10 checks (`105501`–`105510`), initial 20% score, remediated 100% score, and scan-correlated alerts in [validation/verified-sca-comparison.json](validation/verified-sca-comparison.json) and [validation/verified-sca-alerts.json](validation/verified-sca-alerts.json).
3. Discuss built-in CIS check `31139` using [built-in-policy-reference.md](built-in-policy-reference.md) to explain `not applicable` container constraints.

## Expected alerts and results

- Initial scan (`132738330`): 2 passed, 8 failed, 0 not applicable, score `20%`; 8 rule `19011` (level 9) alerts.
- Remediated scan (`1230083220`): 10 passed, 0 failed, 0 not applicable, score `100%`; 8 rule `19010` (level 3) alerts.
- Authoritative current state comes from the authenticated Manager `/sca/{agent_id}` API, whereas alert history tracks state transitions.

## Student provisioning instructions

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2 --output datasets\generated --answer-keys answer_key_generator\keys
```

For full 6-lab cohorts, use `bash scripts/provision-students.sh`. Keep `answer_key_generator/keys/` instructor-only.

## Grading workflow

```powershell
python -m grading.grade --student-id lab05-student-001 --lab-id lab05 --answers path\to\submission.json
```

On Linux with cohort keys, use `bash scripts/grade-student.sh lab05-student-001 lab05 <cohort-id> <submission.json>`.

## Troubleshooting

See [troubleshooting.md](troubleshooting.md) for policy-loading checks, scan wait times, alert vs API differences, and `not applicable` behavior.

## Reset procedure

- Windows: `.\05-Security-Configuration-Assessment\scripts\reset-lab05.ps1`
- Linux: `bash scripts/reset-lab.sh lab05 --confirm`

Restores only `/opt/logmanthan-labs/lab05/live/` to the initial insecure training fixture and restarts `wazuh.agent`; Docker volumes and alert history remain intact.
