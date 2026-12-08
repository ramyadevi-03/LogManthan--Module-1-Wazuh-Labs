# Lab 4 Troubleshooting

## Agent is not Active

Run `.\scripts\health.ps1` (or `bash scripts/health.sh`) and confirm the existing Wazuh services are healthy. The validation script waits for agent `001` to reconnect after restart. Do not recreate enrollment keys or change `.env` credentials as a first response.

## No FIM event appears

1. Confirm the effective agent configuration includes the Lab 4 `<directories>` entry.
2. Check `/var/ossec/logs/ossec.log` for syscheck monitoring-path, scan-start, scan-end, and real-time-start messages.
3. Ensure the baseline scan ended before the operation.
4. Confirm the target is a regular file beneath `/opt/logmanthan-labs/lab04/monitored`.
5. Use a new run ID and file name; create operations use exclusive file creation.

The validation script reports missing evidence explicitly rather than treating an empty result as success.

## Manager alert exists but Indexer result is missing

Indexer ingestion can lag. `lab04_capture.py` polls for corresponding records and fails if the expected Manager events do not appear before its deadline. Check Indexer health and the Manager/Indexer service logs; do not delete alert history or volumes while troubleshooting.

## Hash or metadata does not match

The capture compares Wazuh fields against an independent snapshot of the file. Ensure the content operation completed and the capture is tied to its run ID. Permission and ownership changes do not alter file content hashes. A Wazuh record from an earlier run is not valid evidence for the current exercise.

## Who-data / audit attribution

Who-data is not enabled in this environment. The reference agent is non-privileged, `auditctl` is absent, and the deployment does not add audit capabilities. FIM still reported changes and owner/group metadata. Do not claim that a specific user process caused a change.

## Reset behavior

`.\04-File-Integrity-Monitoring\scripts\reset-lab04.ps1` (or `bash scripts/reset-lab.sh lab04 --confirm`) unlinks only `lab04-*` regular files or symlinks directly under the dedicated monitored directory. It preserves Docker volumes, other paths, and historical alerts. Reset may itself generate normal FIM deletion alerts.

## Non-fatal warnings

Earlier Wazuh configuration validation emitted 54 non-fatal warnings about optional AWS, audit-key, and malicious-IOC lists. These optional lists are unrelated to the Lab 4 syscheck behavior; the lab does not alter unrelated configuration to suppress them.
