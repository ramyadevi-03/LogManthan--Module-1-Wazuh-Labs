# Lab 3 Student Guide

## Delivery model

- **Instructor-controlled live demonstration**: Your instructor operates the shared Wazuh stack (`https://localhost:9443`) and executes live rule correlation sequences on `/var/log/lab/lab03/events.log`. Students do not have individual live Wazuh agents or Docker access.
- **Student dataset investigation**: You analyze your assigned synthetic pack (`scenario.json`, `decoded-outputs.json`, and `questions.json`) derived from verified Wazuh `4.14.11` outputs.

## Goal

Follow one event through Wazuh:

1. A log line is pre-decoded into a timestamp, hostname, and program name.
2. A decoder extracts fields such as the source IP, username, action, and status.
3. Rules evaluate those fields and choose a rule ID and severity.
4. Only rules above level 0 generate security alerts.

All provided events are harmless synthetic examples. Do not use real accounts, production systems, or attack tools.

## Exercise 1 — Read a raw log

Open the example files under [sample-data/samples/](sample-data/samples/). For each line, mark the timestamp, hostname, program name, and message. A syslog-style line begins with:

```text
Dec 04 17:00:00 lab03-reference lmapp: ...
```

Here, the first three values are the timestamp, hostname, and program. The text after the colon is the application message.

## Exercise 2 — Inspect a built-in rule

Review the captured outputs in [validation/verified-rule-testing-outputs.json](validation/verified-rule-testing-outputs.json). Find the `builtin-ssh` event and compare its three phases:

- Phase 1: `timestamp`, `hostname`, and `program_name`.
- Phase 2: decoder `sshd`, `srcip`, and `srcuser`.
- Phase 3: rule `5710`, level `5`, description, groups, and compliance values.

Repeat with `builtin-sudo`, `builtin-systemd`, and `builtin-web`. A decoded event is not automatically an alert: the systemd example matches level 0 and does not generate an alert.

## Exercise 3 — Follow the custom rule tree

The custom application decoder is reused from Lab 2. Lab 3 rules are:

| Rule | Purpose | Level |
|---|---|---:|
| 100310 | Parent for recognized `lab03-` application events | 0 |
| 100311 | Failed application login | 5 |
| 100312 | Denied protected-resource access | 7 |
| 100313 | Successful configuration change | 8 |
| 100314 | Routine health check; no alert | 0 |
| 100315 | Repeated failures from one source | 10 |

Compare `app-auth-failed.log`, `app-access-denied.log`, and `app-config-change.log` with the matching decoded fields and rule in the verified capture. `app-parent-only.log` matches the level-0 parent but not a child. `app-routine-health.log` matches a level-0 routine rule. `app-malformed.log` does not match the complete fields decoder and produces no rule alert.

## Exercise 4 — Understand frequency

Rule 100315 correlates rule 100311 with `frequency="4"`, `timeframe="60"`, and Wazuh's `<same_source_ip />` condition.

- Three same-source failures: no correlation rule match.
- Four same-source failures within 60 seconds: one rule 100315 match, on the fourth event.
- Two sources with two failures each: no correlation rule match.
- Four same-source events whose arrival is spread over more than 60 seconds: no correlation rule match.

The alert count is not the event count. In the verified threshold sequence, four events were submitted and rule 100315 matched once. To test elapsed time, events must actually arrive at different times; timestamps written inside log text alone did not expire the Logtest correlation window.

## Optional local demonstration

Ask the instructor to provide access to the local training stack. The dashboard is <https://localhost:9443>. Do not share credentials. To append an instructor-approved, harmless line to the dedicated Lab 3 source:

```powershell
.\03-Rules-and-Alert-Generation\scripts\generate-lab03-event.ps1 -LogLine 'Dec 04 17:00:00 lab03-reference lmapp: user=student srcip=10.30.0.10 app=lab03-demo action=login status=failed'
```

The local source is `/var/log/lab/lab03/events.log`. It is separate from the Lab 1 and Lab 2 files.
