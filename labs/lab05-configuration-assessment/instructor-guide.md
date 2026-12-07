# Instructor Guide: Lab 5

## Scope and safety

The reference policy evaluates only files in the Lab 5 data volume mounted at `/opt/logmanthan-labs/lab05/live/`. It does not alter host security, modify real SSH/application settings, or enable remote command execution. Reuse the existing Wazuh 4.14.11 stack; do not create a second deployment.

## Run the live exercise

1. Confirm the shared stack is healthy with `.\scripts\health.ps1`.
2. Run `.\scripts\validate-lab05.ps1 -WaitSeconds 240`.
3. Review the initial/post API results and actual alert evidence saved under this directory.
4. Discuss which checks changed and why; use the API captures as current-state evidence and alert records as historical change evidence.
5. Leave the environment remediated for a secure state, or run `.\scripts\reset-lab05.ps1` to restore the initial insecure **training fixture** for another session.

`generate-lab05-event.ps1 -State initial|remediated` provisions only the named Lab 5 state and restarts the reference agent to trigger SCA. The validator verifies scan completion by observing scan-log progress and then polls the authenticated Manager API. It also queries Indexer alerts by the actual scan IDs.

## Policy and checks

Policy ID: `logmanthan_lab05_sca_v1`; policy file: [policy/lab05_training.yml](policy/lab05_training.yml).

| Check ID | Training control |
|---|---|
| 105501 | Password authentication disabled |
| 105502 | Direct root login disabled |
| 105503 | Minimum sample password length is at least 14 |
| 105504 | Sample password complexity enabled |
| 105505 | Debug mode disabled (`none`) |
| 105506 | Approved log destination (`any`) |
| 105507 | HTTPS and HSTS both enabled (`all`) |
| 105508 | Default sample account disabled |
| 105509 | Required sample configuration file exists |
| 105510 | Dedicated sample security directory exists |

## Actual reference outcome

The validated initial assessment returned 2 passed, 8 failed, 0 not applicable, score 20%. After changing the eight failing training values, the next scan returned 10 passed, 0 failed, 0 not applicable, score 100%. The API score was cross-checked against `passed / total_checks * 100`. The eight state changes are recorded in [verified-sca-comparison.json](verified-sca-comparison.json).

Wazuh can emit an alert for a check's state change and a policy summary. It does not emit a new alert for every check on every scan. The alert file is scan-ID correlated to actual Manager records and matching Indexer documents; use the SCA API for the current state.

In the saved reference captures, initial scan ID `132738330` has eight matching Manager alerts and eight Indexer documents (rule `19011`, level 9; failed status changes). Remediated scan ID `1230083220` has eight matching Manager alerts and eight Indexer documents (rule `19010`, level 3; passed status changes). Agent IP fields were removed from the stored evidence.

## Student pack and instructor-key handling

Create a small sample pack:

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2 --output datasets/generated --answer-keys answer_key_generator/keys
```

For 50 students, always isolate both output roots:

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 50 --output $env:TEMP\wazuh-lab05-students --answer-keys $env:TEMP\wazuh-lab05-keys
```

Do not distribute `answer_key_generator/keys/`; it is excluded by `.gitignore`. Student JSON files have no embedded answers. Each generated dataset is labeled synthetic; the provenance points to actual verified Wazuh reference captures.

Grade a student submission using the shared utility:

```powershell
python -m grading.grade --student-id lab05-student-001 --lab-id lab05 --answers path\to\submission.json
```

## Built-in policy discussion

The built-in Amazon Linux 2023 CIS profile is appropriate only to the reference-agent container OS. It is not a host audit. A representative check is 31139, “Ensure SSH root login is disabled”; the running Wazuh API returned it as not applicable because `sshd -T` could not run (`Invalid path or wrong permissions to run command 'sshd -T'`). See [built-in-policy-reference.md](built-in-policy-reference.md) for the actual metadata and mappings.
