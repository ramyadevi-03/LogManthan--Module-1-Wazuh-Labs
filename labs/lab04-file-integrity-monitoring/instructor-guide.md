# Instructor Guide: Lab 4

## Preparation

1. Keep the existing `.env` secret file and shared Wazuh volumes intact.
2. Start the stack and confirm service health with `.\scripts\start.ps1` and `.\scripts\health.ps1`.
3. Run `.\scripts\validate-lab04.ps1`. It waits for agent 001 to be Active, confirms the baseline/realtime messages, creates unique controlled files, verifies matching Manager and Indexer alerts, and restarts the agent to verify monitoring resumes.
4. Review the saved actual evidence in `verified-fim-alerts.json` and `verified-indexed-alerts.json`.
5. Generate student packs and keys. Use isolated output and key roots for cohort tests.

## Teaching sequence

1. Introduce the monitored directory and `check_all`/`realtime` settings in `fim-config.xml`.
2. Explain that baseline completion precedes changes; otherwise first observations can be confused with the intended change sequence.
3. Review one `added`, one content `modified`, one `deleted`, and one metadata-only `modified` alert.
4. Have students compare actual or supplied before/after hashes and permissions.
5. Clarify that rule IDs/severities in this lab are observed Wazuh outputs, not values students should guess.
6. Contrast actual reference evidence with the labelled synthetic student dataset.

## Controlled demonstration

`.\scripts\validate-lab04.ps1` runs creation, content modification, deletion, permission change, ownership change, agent restart, and a post-restart create operation. The helper is constrained to regular files beneath the Lab 4 monitored directory and uses unique run IDs.

For one additional harmless operation:

```powershell
.\scripts\generate-lab04-event.ps1 -Operation create -RunId instructor-demo-01 -FileName lab04-instructor-demo-01-created.txt -Content "training-only sample`n"
```

The helper checks the file name/run ID pairing and uses exclusive creation. Use `.\scripts\reset-lab04.ps1` to remove files prefixed `lab04-` from the monitored directory after class. The reset intentionally leaves the persistent volume, Manager/Indexer history, and other paths untouched.

## Assessment and grading

Each generated student pack includes `scenario.json`, `fim-alerts.json`, `questions.json`, and `assessment-metadata.json`. No `answer-key.json` is written into the student directory. Keys are written separately to `answer_key_generator/keys/<student-id>/lab04/answer-key.json`.

Grade a JSON submission with:

```powershell
python -m grading.grade --student-id lab04-student-001 --lab-id lab04 --answers path\to\submission.json
```

The grader checks student/lab ownership of the key. Restrict key storage and do not copy it into course/student output locations.

## Interpretation notes

- Observed rule mapping: 554 level 5 (added), 550 level 7 (modified), 553 level 7 (deleted).
- Content-modification alert hashes/sizes matched independent snapshots.
- Permissions and owner/group changes were visible in syscheck.
- Who-data attribution is not available in this container: it is non-privileged and `auditctl` is absent. Do not describe the events as user-attributed.
- Wazuh logged 54 non-fatal warnings for optional AWS, audit-key, and malicious-IOC lists during earlier configuration checks. They are unrelated to FIM and are intentionally not suppressed.
