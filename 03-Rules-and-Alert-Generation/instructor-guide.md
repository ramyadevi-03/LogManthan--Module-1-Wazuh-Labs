# Instructor Guide: Rules and Alert Generation

## Lab setup

- Ensure the shared Wazuh `4.14.11` Manager, Indexer, Dashboard, and reference agent are running with the existing `.env` (`.\scripts\start.ps1` / `bash scripts/start.sh`).
- Confirm Dashboard is accessible on loopback `https://localhost:9443` and `/var/log/lab/lab03/events.log` is configured on agent `001`.
- Run `.\scripts\health.ps1` and `.\03-Rules-and-Alert-Generation\scripts\validate-lab03.ps1` from the repository root.

## Demonstration procedure

1. Ask students to identify syslog predecoder fields in [sample-data/samples/](sample-data/samples/).
2. Compare built-in SSH, sudo, systemd, and HTTP 401 records against [validation/verified-rule-testing-outputs.json](validation/verified-rule-testing-outputs.json).
3. Trace a failed login from Lab 2 decoder `lm_lab02_custom_app_fields`, through parent `100310`, to child `100311` in [config/custom_rules.xml](config/custom_rules.xml), and contrast child rules `100312`–`100314`.
4. Submit a live four-event failure sequence with a unique username and IP to demonstrate rule `100315` correlation:
   ```powershell
   $lines = 1..4 | ForEach-Object {
       $stamp = (Get-Date).ToString('MMM dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
       "$stamp lab03-reference lmapp: user=lab03-live srcip=10.30.99.17 app=lab03-live-portal action=login status=failed"
   }
   .\03-Rules-and-Alert-Generation\scripts\generate-lab03-event.ps1 -LogLines $lines
   .\03-Rules-and-Alert-Generation\scripts\validate-lab03.ps1 -RequireLiveAlert -SourceIp 10.30.99.17 -Username lab03-live
   ```

## Expected alerts and results

- Built-ins: SSH `5710`/5, sudo `5403`/4, systemd `40700`/0 (no alert), web `31101`/5.
- Application rules: parent `100310`/0, login failure `100311`/5, access denial `100312`/7, configuration change `100313`/8, routine `100314`/0.
- Frequency correlation: 3 failures -> no `100315`; 4th same-source failure within 60s -> one `100315`/10 match; two sources (2+2) and 63s elapsed sequence -> zero `100315` matches.
- Reference captures: [validation/verified-rule-testing-outputs.json](validation/verified-rule-testing-outputs.json), [validation/verified-builtin-rules.json](validation/verified-builtin-rules.json), and [validation/verified-indexed-alerts.json](validation/verified-indexed-alerts.json).

## Student provisioning instructions

```powershell
python -m scenario_generator.generate --student-id lab03-student-101 --lab-id lab03 --seed 20261204 --students 2 --output datasets\generated --answer-keys answer_key_generator\keys
```

For full 6-lab cohort provisioning, use `bash scripts/provision-students.sh`. Keep `answer_key_generator/keys/` instructor-only.

## Grading workflow

```powershell
python -m grading.grade --student-id lab03-student-101 --lab-id lab03 --answers path\to\submission.json
```

On Linux with cohort keys, use `bash scripts/grade-student.sh lab03-student-101 lab03 <cohort-id> <submission.json>`.

## Troubleshooting

See [troubleshooting.md](troubleshooting.md) for non-fatal bundled ruleset warnings, `app=lab03-*` scoping, Logtest timing windows, and Indexer checks.

## Reset procedure

- Windows: `.\03-Rules-and-Alert-Generation\scripts\reset-lab03.ps1`
- Linux: `bash scripts/reset-lab.sh lab03 --confirm`

Archives and clears only `/var/log/lab/lab03/events.log` and restarts `wazuh.agent`; alert history and Docker volumes are preserved.
