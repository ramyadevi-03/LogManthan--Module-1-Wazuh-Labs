# Student Guide: File Integrity Monitoring

## What you will learn

By the end of this lab, you can explain what a file baseline is, distinguish file creation/modification/deletion events, compare file hashes, and read the related Wazuh rule and severity.

## Before you begin

- **Instructor-controlled live demonstration**: The instructor starts the shared Wazuh environment (`https://localhost:9443`), ensures reference agent `001` completed its baseline scan, and performs controlled operations under `/opt/logmanthan-labs/lab04/monitored/`. Students do not receive individual live Wazuh agents or Docker access.
- **Student dataset investigation**: You analyze your assigned synthetic pack (`scenario.json`, `fim-alerts.json`, and `questions.json`).

The exercise uses harmless text/configuration samples only. It does not change operating-system files.

## FIM in simple terms

Wazuh syscheck records monitored file attributes as a baseline. Later scheduled scans or real-time filesystem notifications compare current state with that baseline. Depending on the change, an alert may report file path, event type, size, permissions, ownership, timestamps, and hashes.

The actual agent configuration excerpt is shown in [config/fim-config.xml](config/fim-config.xml), and sample files are under [sample-data/samples/](sample-data/samples/). In this lab the baseline scan runs on agent startup and real-time monitoring starts only after the scan completes.

## Exercises

1. **Find the monitored path.** Read the `<directories>` entry in the configuration. Identify the scan frequency, real-time flag, and checked attributes.
2. **Creation.** Ask the instructor to create a harmless configuration sample. In the corresponding FIM record, find `syscheck.path`, `syscheck.event`, `rule.id`, and `rule.level`.
3. **Modification.** Compare `size_before` with `size_after`, and `sha256_before` with `sha256_after`. A changed SHA-256 indicates the bytes changed; it does not explain whether the change was authorized.
4. **Deletion.** Find the event whose `syscheck.event` is `deleted`. Confirm the file path and rule.
5. **Permissions and ownership.** Compare `perm_before`/`perm_after`, then `uid_before`/`uid_after` and `gid_before`/`gid_after` when included.
6. **Independent investigation.** Use the supplied `scenario.json`, `fim-alerts.json`, and `questions.json`. Check the provenance fields before treating a record as live evidence.

## Reading a FIM alert

- `syscheck.event`: Wazuh's change classification (`added`, `modified`, or `deleted`).
- `syscheck.path`: monitored file path.
- `syscheck.changed_attributes`: attributes Wazuh reported as changed, where present.
- `syscheck.sha256_before` and `sha256_after`: previous/current SHA-256 values for content changes.
- `rule.id`, `rule.level`, `rule.description`: detection rule metadata. The level is not a percentage or a file-risk score.

The repository's verified examples show rule 554/level 5 for additions, rule 550/level 7 for modifications, and rule 553/level 7 for deletion on the validated Wazuh version. Always use the output supplied with your exercise; do not assume every deployment has identical custom rules.

## Provenance

[validation/verified-fim-alerts.json](validation/verified-fim-alerts.json) and [validation/verified-indexed-alerts.json](validation/verified-indexed-alerts.json) are sanitized records of actual controlled operations on the reference Wazuh agent. Your individualized student dataset is synthetic. It has unique files, contents, hashes, timestamps, and hostnames, with expected FIM records based on the verified reference rules. It is not a claim that those per-student events were sent to a live agent.

Submit only your answers. Instructor answer keys are stored separately and are not student materials.
