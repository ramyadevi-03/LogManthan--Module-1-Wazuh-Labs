# Lab 4: File Integrity Monitoring

This lab teaches how Wazuh File Integrity Monitoring (FIM) establishes a file baseline and reports controlled changes. It uses the shared Wazuh 4.14.11 stack and the existing Linux reference agent; it does not create per-student Wazuh agents or VMs.

## Status and verified behavior

- The reference agent monitors `/opt/logmanthan-labs/lab04/monitored` using syscheck, `check_all="yes"`, and real-time monitoring.
- The initial scan completed before the controlled operations. A second baseline and real-time monitoring were confirmed after restarting the agent.
- The live run recorded 10 events in both Manager `alerts.json` and the Indexer: six additions, three modifications, and one deletion.
- Rules were read from actual Wazuh 4.14.11 alerts: **554 / level 5** for additions, **550 / level 7** for modifications, and **553 / level 7** for deletion.
- Content hashes and sizes from the content-modification alert matched independently measured file state. A permission change from `rw-r--r--` to `rw-------` and a UID/GID change from `0` to `65534` were also observed.
- Who-data attribution is not enabled. The reference agent is not privileged and has no `auditctl`; native real-time syscheck and ownership/permission monitoring were verified.

Actual sanitized evidence is in [verified-fim-alerts.json](./verified-fim-alerts.json) and [verified-indexed-alerts.json](./verified-indexed-alerts.json). Evidence files contain actual reference-agent output; generated student packs are synthetic projections and are labelled separately.

## Lab materials

- [Student guide](./student-guide.md)
- [Instructor guide](./instructor-guide.md)
- [Technical design](./technical-design.md)
- [Assessment](./assessment.md)
- [Troubleshooting](./troubleshooting.md)
- [FIM configuration reference](./fim-config.xml)
- [Sample files](./samples/)

## Run and validate

From the repository root in PowerShell:

```powershell
.\scripts\health.ps1
.\scripts\validate-lab04.ps1
.\scripts\generate-lab04-event.ps1 -Operation create -RunId class-demo-01 -FileName lab04-class-demo-01-created.txt -Content "harmless training configuration`n"
.\scripts\reset-lab04.ps1
```

`validate-lab04.ps1` performs uniquely named file operations, verifies Manager and Indexer records and compares Wazuh hash/size/permission/ownership fields with independent snapshots. Reset removes only `lab04-*` files in the dedicated monitored directory. It does not remove Docker volumes or alert history; normal deletion alerts can be produced.

Generate and grade a student pack:

```powershell
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 2
python -m grading.grade --student-id lab04-student-001 --lab-id lab04 --answers path\to\submission.json
```

Use temporary roots for a 50-student generation check so existing instructor keys remain untouched:

```powershell
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab04-students --answer-keys $env:TEMP\wazuh-lab04-keys
```

Student files are written to `datasets/generated/<student-id>/lab04/`; instructor answer keys are stored separately under `answer_key_generator/keys/<student-id>/lab04/`. Never distribute the key directory.
