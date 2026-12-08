# Infrastructure notes

## Version and official procedure

All Wazuh component images in Compose are pinned to **4.14.11**, matching the Wazuh Docker documentation's pinned single-node release at the time this repository was prepared. Certificate generation uses the upstream `wazuh/wazuh-certs-generator:0.0.5` tool. See the [official Wazuh Docker deployment documentation](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) and the [official v4.14.11 single-node Compose definition](https://github.com/wazuh/wazuh-docker/tree/v4.14.11/single-node).

This repo's Compose file is a local adaptation, not a byte-for-byte upstream stack. It binds ports to loopback and adds a test agent, controlled event writer, health checks, and persistent volumes.

## Images and runtime dependencies

| Purpose | Image | Tag |
|---|---|---|
| Wazuh manager | `wazuh/wazuh-manager` | `4.14.11` |
| Wazuh indexer | `wazuh/wazuh-indexer` | `4.14.11` |
| Wazuh dashboard | `wazuh/wazuh-dashboard` | `4.14.11` |
| Linux reference agent | `wazuh/wazuh-agent` | `4.14.11` |
| Official TLS certificate generator | `wazuh/wazuh-certs-generator` | `0.0.5` |
| One-shot harmless event writer | `python` | `3.12.12-alpine3.22` |

The host requires Docker Desktop with the Linux/WSL 2 backend, Docker Compose v2, PowerShell, and Python 3.10+ for offline dataset generation and tests. The training code uses only Python's standard library. The certificate utility and image pulls require network access to the configured registry on first use; no image build context or local host path is baked into the images. Compose file mounts and secrets are relative to the repository; generated certificates and runtime credential files remain local and are excluded from Git.

Lab 2 adds no images or third-party Python packages. Its custom decoder/rule are read-only bind mounts from `../02-Log-Analysis-and-Decoders/config/` relative to the Compose file, its reference-agent input is a separate file under `/var/log/lab/lab02/`, and its capture/indexer-check utilities are mounted read-only into the manager. The student generator and grader use only Python standard-library modules. Paths are repository-relative; there are no developer-machine absolute paths in the deployment.

## Prerequisites and validation status

Wazuh documents at least 4 CPU cores, 8 GB RAM, and 50 GB disk for single-node Docker. On 2026-12-04, the host had 12 logical processors, 15.73 GB physical RAM, 2.07 GiB Windows free memory after deployment, and 81.7 GiB free disk. Docker Engine 29.10.1, Docker Desktop 4.101.0, and Compose 5.8.1 were active. The Docker WSL VM reports 7.622 GiB total. Ubuntu and `docker-desktop` are running under WSL 2; `vm.max_map_count=1048576`, above Wazuh's 262144 requirement.

**Live validation completed on 2026-12-04.** All four Compose services (manager, indexer, dashboard, agent) reported healthy. Agent `001` (`lab-linux-agent`) was Active on Wazuh 4.14.11. The controlled SSH event was collected from `/var/log/lab/auth.log`, generated as rule `5710` at severity `5`, and was retrieved from the Indexer. The Dashboard returned HTTP 302 at `https://localhost:9443/` and its authenticated `/api/status` health probe returned HTTP 200.

An existing Keycloak container occupies host port 8443, so this project's dashboard binding is 9443. This validation created the project's containers and named volumes; no unrelated containers or volumes were modified or removed. Ports published by this Compose file bind to loopback.

For Docker Desktop on Windows, configure `vm.max_map_count=262144` in the Docker Desktop WSL 2 Linux environment as described by Wazuh. The observed value, 1048576, meets that requirement. Although startup and live validation succeeded, the host had only 2.07 GiB free physical memory after deployment; monitor memory and indexer health, and avoid additional heavy workloads.

## Credentials and certificates

Run `scripts\initialize-secrets.ps1` once to create three distinct cryptographic 64-character hexadecimal passwords in `.env`, then restrict the file to the current user, SYSTEM, and local Administrators. Compose fails closed for missing secrets. `.env`, generated certificate files, and generated runtime credential configs are excluded from Git. `scripts\start.ps1` generates the official Wazuh TLS certificates and bcrypt hashes for the local indexer administrator and dashboard service account before starting the stack. The hash utility is invoked with `OPENSEARCH_JAVA_HOME` set explicitly because the image's Java path is not in the default shell PATH. The manager API password is passed to the manager and dashboard through protected local configuration/environment. Never restore the official sample/default passwords.

The dashboard publishes HTTPS to `https://localhost:9443`; the manager API and indexer publish only to host loopback on 55000 and 9200. Agent transport ports are also loopback-published. Do not change these bindings to `0.0.0.0` for a student-facing deployment. This single-node development stack is not a multi-tenant production deployment.

| Port | Protocol | Local development use | Central deployment policy |
|---|---|---|---|
| 9443 (container 5601) | HTTPS/TCP | Instructor dashboard, loopback only | Authenticated TLS gateway only |
| 1514 | TCP | Agent event transport, loopback published | Private agent-to-manager route |
| 1515 | TCP | Agent registration, loopback published | Restrict to provisioning network/window |
| 55000 | HTTPS/TCP | Manager API, loopback only | Private service network; never student/public |
| 9200 | HTTPS/TCP | Indexer API, loopback only | Private service network; never student/public |
| 514 | UDP | Optional syslog listener, loopback only | Enable only when required; restrict sources |

Compose service DNS (`wazuh.manager`, `wazuh.indexer`) is scoped to the project's private network. No external student traffic is enabled by this configuration.

## Commands

Run PowerShell scripts from the repo root:

```powershell
.\scripts\initialize-secrets.ps1
.\scripts\start.ps1
.\scripts\health.ps1
.\01-Agent-Monitoring-and-Log-Collection\scripts\generate-lab-event.ps1
.\scripts\stop.ps1
```

`start.ps1` was executed successfully using the existing `.env`; `.env` was not rewritten. `health.ps1` verified all services. `stop.ps1` was exercised and stops only this Compose project's services while retaining containers, network, named volumes, and the agent's local enrollment state. `start.ps1` then restarted the same containers and the agent returned Active. `cleanup.ps1` removes named Compose volumes and permanently deletes local Wazuh data; do not use it as routine shutdown.

The startup script generates missing certificates and runtime hashes, then starts the services. `health.ps1` polls for up to three minutes because Compose starts dependent services before their internal health checks necessarily pass. The manager health check uses the authenticated API token endpoint; the dashboard check uses its authenticated `/api/status` endpoint, avoiding false failures from unauthenticated HTTP 401 responses.

## CyberRange deployment planning (future work)

The current single-node Compose stack is a local instructor/dev deployment and is **not sized or secured for 50 concurrent students**. Wazuh's documented single-node floor is 4 CPU cores, 8 GB available RAM, and 50 GB free disk; allocate additional host capacity for the agent, Docker overhead, data growth, and concurrent searches. The test host's Docker VM has 7.622 GiB total and Windows had 2.07 GiB free physical RAM after startup. Provision a larger centralized host and measure peak load rather than assuming this lab stack will support a cohort.

For centralized deployment, put manager-agent transport, management API, indexer, dashboard, identity provider, LogManthan, and CyberRange components on private routed networks with explicit firewall policy. Agent event delivery uses TCP 1514; enrollment uses TCP 1515 and should be restricted to a controlled provisioning network/time window. The dashboard should be exposed only through an authenticated TLS reverse proxy/approved student gateway. Keep manager API TCP 55000 and indexer TCP 9200 private to their service networks; never expose them to students or the public Internet. Use private service DNS, managed TLS, per-student authorization at ingestion/search/dashboard/grading, secrets management, rate limits, audit logs, backups, retention policies, and controlled egress for image/feed updates. In this development Compose file, all published ports bind to host loopback and containers communicate on the project network. Any CyberRange port mapping, student-to-tenant isolation, concurrent session capacity, and cross-network routing must be designed and load/security-tested separately.

## Real-agent validation result

The observed record was:

| Field | Verified Wazuh value |
|---|---|
| Timestamp | `2026-12-04T07:18:57.490+0000` |
| Agent | `001`, `lab-linux-agent` |
| Agent OS | Linux, WSL2 kernel `6.6.87.2-microsoft-standard-WSL2` |
| Log source | `/var/log/lab/auth.log` |
| Rule / severity | `5710` / `5` |
| Description | `sshd: Attempt to login using a non-existent user` |
| Event | `Failed password for invalid user labuser from 192.0.2.44 port 42424 ssh2` |

This was captured in the Manager's `alerts.json` and queried from `wazuh-alerts-*` in the Indexer. The event source IP is documentation-only TEST-NET address `192.0.2.44`; the alert's agent IP is an ephemeral Docker-network address and must not be used as a deployment constant. The rule matches the [official Wazuh 4.14.11 SSH rules](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml).

## Lab 2 runtime and validation

The Lab 2 decoder and companion rule are mounted from `02-Log-Analysis-and-Decoders/config/custom_decoder.xml` and `custom_rule.xml` into the manager's local decoder/rule directories. Manager ruleset configuration explicitly includes those directories. The manager reads the custom sample fixture read-only; the reference agent writes actual controlled events only to `/var/log/lab/lab02/events.log`, separate from Lab 1's auth log. `02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1` runs Wazuh's native `wazuh-logtest` over all seven fixture cases, and `-RequireIndexedAlert` additionally verifies actual indexed custom-decoder output.

Live validation confirmed SSH `sshd` rule `5710`/level `5`; sudo rule `5403`/level `4`; systemd decoder/rule `40700`/level `0` with no alert; Apache `web-accesslog` rule `31101`/level `5`; and the custom decoder `lm_lab02_custom_app_fields` with rule `100210`/level `3`. The real agent record from `/var/log/lab/lab02/events.log` was indexed with `srcuser=labuser`, `srcip=10.12.4.26`, `app=ledger`, `action=login`, and `status=failed`. The malformed custom line matched only the parent decoder; the wrong program had no decoder and did not generate an alert.

An unauthenticated request to the Dashboard `/api/status` endpoint returned HTTP 401 during the latest endpoint probe, which confirms the local HTTPS service is reachable and enforcing authentication. `health.ps1` uses the configured authenticated probe for the actual health result. The browser URL remains `https://localhost:9443`.

The Lab 2 event/reset scripts operate only on the single Lab 2 event file and retain any rotated file as an archive. They do not remove containers, volumes, student outputs, or Lab 1 files. Use `scripts\stop.ps1` / `scripts\start.ps1` for routine persistence checks; do not use `cleanup.ps1` or `docker compose down -v`.
