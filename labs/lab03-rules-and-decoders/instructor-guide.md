# Lab 3 Instructor Guide

## Prerequisites

- Existing Wazuh 4.14.11 Manager, Indexer, Dashboard, and reference agent.
- Existing `.env` credentials; this lab never initializes or replaces them.
- Docker Compose and the existing persistent volumes.
- Dashboard bound to `127.0.0.1:9443` (`https://localhost:9443`).
- The agent's dedicated `/var/log/lab/lab03/events.log` source.

Run `.\scripts\health.ps1` and `.\scripts\validate-lab03.ps1` from the repository root. The validation script records non-fatal warnings for optional AWS, audit-key, and IOC lists separately from the Lab 3 rule validation.

## Teaching sequence

1. Ask students to identify the syslog predecoder fields in `samples/`.
2. Compare the builtin SSH, sudo, systemd, and HTTP 401 records with actual Phase 1/2/3 captures.
3. Explain that a decoder describes fields; a rule evaluates those fields; level 0 suppresses alert generation.
4. Trace a failed login from Lab 2 decoder `lm_lab02_custom_app_fields`, through parent `100310`, to child `100311`.
5. Compare child rules `100312`–`100314`, including benign and parent-only cases.
6. Submit three, then four, controlled same-source failures in one Logtest session. Contrast with two-source and elapsed-time tests.
7. Review questions in student packs. Keep matching keys under `answer_key_generator/keys/`; never distribute them.

## Verified behavior

The attached native capture records Wazuh v4.14.11. Observed matches:

- Built-ins: SSH `5710`/5, sudo `5403`/4, systemd `40700`/0, and web `31101`/5.
- Application: parent `100310`/0, login failure `100311`/5, access denial `100312`/7, configuration change `100313`/8, and routine `100314`/0.
- Frequency: three failures produce no `100315`; the fourth same-source failure produces one `100315`/10 match. Two sources and the 63-second elapsed sequence produce none.

`verified-rule-testing-outputs.json` includes the exact Phase 1, Phase 2, Phase 3 transcript, extracted fields, and alert/no-alert outcome for each input. `verified-builtin-rules.json` preserves the installed rule XML as read from the running Manager.

## Live event demonstration

To produce an actual indexed frequency alert, use a unique username and source IP so existing alert history cannot be confused with the test:

```powershell
$lines = 1..4 | ForEach-Object {
    $stamp = (Get-Date).ToString('MMM dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    "$stamp lab03-reference lmapp: user=lab03-live srcip=10.30.99.17 app=lab03-live-portal action=login status=failed"
}
.\scripts\generate-lab03-event.ps1 -LogLines $lines
.\scripts\validate-lab03.ps1 -RequireLiveAlert -SourceIp 10.30.99.17 -Username lab03-live
```

The validation checks the matching rule 100315 event in Manager `alerts.json` and the Indexer. To verify source separation, append two failures from each of two new source addresses and pass both to `-NegativeSourceIp`; the script requires no 100315 alert for those addresses in either store.

Use the safe reset when preparing a fresh exercise:

```powershell
.\scripts\reset-lab03.ps1
```

It archives and empties only the Lab 3 log and restarts only the reference agent. It does not erase alert history, stop other services, or remove Docker volumes.

## Student generation and grading

Create two packs with a fixed seed:

```powershell
python scenario_generator\generate.py --student-id lab03-student-101 --lab-id lab03 --seed 20261204 --students 2 --output datasets\generated --answer-keys answer_key_generator\keys
```

Use a private `--answer-keys` location for cohort generation. The `--students 50` portability check uses a temporary scenario directory and a separate temporary key directory. Student files include synthetic scenarios, expected structured outputs, questions, and metadata; they do not contain answer keys.

Use `python grading\grade.py --student-id lab03-student-101 --lab-id lab03 --answers <submission.json>` for scoring.
