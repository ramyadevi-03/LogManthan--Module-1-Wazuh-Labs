# Instructor Guide: File Integrity Monitoring

## Lab setup

1. Keep the existing `.env` secret file and shared Wazuh volumes intact.
2. Start the stack and confirm service health with `.\scripts\start.ps1` and `.\scripts\health.ps1` (or `bash scripts/start.sh` and `bash scripts/health.sh` on Linux).
3. Review the FIM configuration excerpt in [config/fim-config.xml](config/fim-config.xml) and saved reference evidence in [validation/verified-fim-alerts.json](validation/verified-fim-alerts.json) and [validation/verified-indexed-alerts.json](validation/verified-indexed-alerts.json).

## Demonstration procedure

Run the full automated live validation or a single controlled operation:

```powershell
.\04-File-Integrity-Monitoring\scripts\validate-lab04.ps1
.\04-File-Integrity-Monitoring\scripts\generate-lab04-event.ps1 -Operation create -RunId instructor-demo-01 -FileName lab04-instructor-demo-01-created.txt -Content "training-only sample`n"
```

1. Introduce the monitored directory and `check_all`/`realtime` settings in [config/fim-config.xml](config/fim-config.xml).
2. Explain that baseline completion precedes changes; otherwise initial discoveries can be confused with change events.
3. Review one `added`, one content `modified`, one `deleted`, and one metadata-only `modified` alert in the Dashboard (`https://localhost:9443`) or saved evidence.
4. Contrast actual reference evidence with the labelled synthetic student dataset.

## Expected alerts and results

- Observed rule mapping: `554` level `5` (`added`), `550` level `7` (`modified`), `553` level `7` (`deleted`).
- Content-modification alert hashes and byte sizes matched independent snapshots.
- Permission (`rw-r--r--` -> `rw-------`) and UID/GID (`0` -> `65534`) changes were captured by `syscheck`.
- Who-data attribution is unavailable because the agent container is non-privileged and has no `auditctl`.

## Student provisioning instructions

```powershell
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 2
```

For full 6-lab cohorts, use `bash scripts/provision-students.sh`. Each pack includes `scenario.json`, `fim-alerts.json`, `questions.json`, and `assessment-metadata.json`. Keys remain isolated under `answer_key_generator/keys/`.

## Grading workflow

```powershell
python -m grading.grade --student-id lab04-student-001 --lab-id lab04 --answers path\to\submission.json
```

On Linux with cohort keys, use `bash scripts/grade-student.sh lab04-student-001 lab04 <cohort-id> <submission.json>`.

## Troubleshooting

See [troubleshooting.md](troubleshooting.md) for agent health, baseline timing, Indexer lag, hash checks, and `who-data` notes.

## Reset procedure

- Windows: `.\04-File-Integrity-Monitoring\scripts\reset-lab04.ps1`
- Linux: `bash scripts/reset-lab.sh lab04 --confirm`

Removes only `lab04-*` regular files or symlinks directly under `/opt/logmanthan-labs/lab04/monitored`. Docker volumes and Manager/Indexer alert history are preserved.
