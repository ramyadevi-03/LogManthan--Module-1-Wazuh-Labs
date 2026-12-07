# Docker Deployment Guide

## Scope and host requirements

This is a development/training deployment, not a production or multi-tenant Wazuh service. Use a Linux host with Docker Engine and Compose v2, at least 4 CPU cores, 8 GB RAM, and 50 GB free disk. The current Windows/WSL2 development machine has 12 Docker CPUs and 7.622 GiB Docker memory, but only 5.38 GB free host disk and 1.74 GB free physical RAM; it is not suitable for a second full stack.

All Wazuh components use pinned `4.14.11` images. The helper image uses `python:3.12.12-alpine3.22`. The reference stack uses named volumes and a private Compose network. Dashboard, Indexer, Manager API and agent registration/listener ports bind to loopback only.

## First start

```bash
bash scripts/setup.sh
bash scripts/start.sh
bash scripts/health.sh
```

`setup.sh` creates three distinct random hex passwords in `.env` if missing, initializes certificates with the pinned Wazuh certificate generator, and renders ignored runtime credential files. It does not print credentials. Keep `.env`, private certificates and generated runtime files out of backups shared with students.

The Lab 6 endpoint is optional:

```bash
ENABLE_LAB06=1 bash scripts/start.sh
```

The shared services and reference agent start without Lab 6. No service publishes a vulnerable application port. The endpoint has no host-published ports.

## Ports and environment

| Port | Service | Bind | Purpose |
|---|---|---|---|
| 1514/TCP | Manager | 127.0.0.1 | Agent event transport |
| 1515/TCP | Manager | 127.0.0.1 | Enrollment |
| 514/UDP | Manager | 127.0.0.1 | Optional syslog |
| 55000/TCP | Manager API | 127.0.0.1 | Instructor API access |
| 9200/TCP | Indexer | 127.0.0.1 | Instructor Indexer queries |
| 9443/TCP | Dashboard | 127.0.0.1 | Local Dashboard |

Required variables in ignored `.env`: `WAZUH_INDEXER_PASSWORD`, `WAZUH_DASHBOARD_PASSWORD`, `WAZUH_API_PASSWORD`. `.env.example` contains names only.

## Lifecycle and storage

```bash
bash scripts/stop.sh
```

`stop.sh` stops containers but preserves volumes. Do not use the separately guarded `scripts/cleanup.sh` unless deleting persistent records is intended; it requires `CONFIRM_CLEANUP=DELETE_WAZUH_LAB_VOLUMES`.

Back up named volumes while services are stopped, and separately back up `.env` and private certificates in an approved secrets store. Restoring a volume without its matching credentials/certificates may prevent startup. The repository does not yet include a tested automated backup/restore tool.

## Offline operation

Vulnerability Detection requires current CTI content for fresh CVE matching. Initial feed initialization needs outbound HTTPS from the Manager; see the Lab 6 [offline feed guide](../labs/lab06-vulnerability-detection/offline-feed-guide.md). Offline operation is limited to already-cached feeds and previously captured evidence; it does not promise current vulnerability coverage.
