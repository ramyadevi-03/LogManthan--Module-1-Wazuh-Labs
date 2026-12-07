# Lab 4 Technical Design

## Shared deployment

Lab 4 reuses the repository's existing Wazuh 4.14.11 Manager, Indexer, Dashboard, and enrolled Linux reference agent. Dashboard remains on `https://localhost:9443`. No new Wazuh deployment, student agent, or VM is created.

The deployment-managed source of agent configuration is [`infrastructure/agents/ossec.conf`](../../infrastructure/agents/ossec.conf). Compose mounts a persistent `lab04-files` volume at the dedicated monitored path and mounts the repository's `scripts/lab04_file_ops.py` read-only into the agent. Configuration is applied through repository files and Compose, not by editing a running container manually.

## Syscheck configuration

See [fim-config.xml](./fim-config.xml) for the exact excerpt. It enables startup scanning, a 43,200-second scheduled frequency, `check_all`, and real-time monitoring. Wazuh logs confirmed size, permissions, owner/group, mtime, inode, MD5, SHA-1, and SHA-256 checks.

The validation sequence confirms a scan start and end before real-time monitoring, performs actual file operations in the Linux agent container, then restarts the agent and verifies a new baseline and resumed real-time events.

## Event pipeline and evidence

```text
controlled file operation
  -> agent syscheck baseline/realtime monitor
  -> Manager rule evaluation and alerts.json
  -> Indexer wazuh-alerts-* document
  -> Dashboard
```

The live capture contains ten matching Manager records and ten matching Indexer records for a unique run ID. It sanitizes agent IP data and preserves fields needed for training, including `agent`, `decoder`, `rule`, and `syscheck`. The capture code checks that each Manager event has a corresponding Indexer key before saving evidence.

Rule IDs and levels are taken from the captured alerts: 554/5 (`added`), 550/7 (`modified`), and 553/7 (`deleted`). The dataset generator reads this evidence and fails closed if the capture lacks the relevant event types, rule metadata, Manager/Indexer correspondence, Wazuh version, or baseline/realtime proof.

## Student-specific generation

`scenario_generator/lab04.py` generates deterministic synthetic scenarios using the requested seed. Every file state stores content, byte size, permissions, UID/GID, and MD5/SHA-1/SHA-256 computed from the actual generated UTF-8 bytes. The event validator checks the existence/order constraints (create before modify/delete), metadata-only changes, hashes, and synthetic provenance.

`fim-alerts.json` is an explicitly synthetic expected-output projection using verified Wazuh rule and decoder values. It is not a per-student live alert capture. `verified-fim-alerts.json` remains the separate actual reference capture.

## Safety and portability

- Only `/opt/logmanthan-labs/lab04/monitored` is monitored and reset.
- File operations accept role-tagged names for one run and regular top-level files only.
- The reset does not delete volumes or alert history.
- Compose paths are repository-relative; the helper uses Python standard library APIs and runs in the Linux reference-agent container.
- Who-data is disabled because the container has neither `auditctl` nor privileged/audit capabilities. No extra privileges were granted.
- Student-specific data generation does not provision agents.
