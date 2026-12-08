# LogManthan — Module 1: Wazuh SIEM Labs

Lab-oriented repository for **Module 1 (Wazuh SIEM Labs)** of the **LogManthan AI SOC Certified Engineer** program. The module provides six hands-on Wazuh `4.14.11` labs, a centralized Docker Compose stack, deterministic synthetic student dataset/assessment generators, and an automated grading framework.

> **Scope note:** All six labs, Docker packaging, cohort provisioning, and automated grading are implemented and locally validated. Independent Linux server deployment, CyberRange/LogManthan API integration, student authentication, and 50-concurrent-user load testing remain pending integration work.

---

## 1. Module overview

Module 1 trains SOC analysts on core Wazuh SIEM workflows across six progressive labs:

1. Agent monitoring and log collection.
2. Log analysis, pre-decoding, built-in decoders, and custom decoders.
3. Custom rule hierarchies, severity assignment, and frequency/source correlation.
4. File Integrity Monitoring (FIM / `syscheck`).
5. Security Configuration Assessment (SCA) and compliance remediation.
6. Syscollector inventory and Vulnerability Detection (CVE/CVSS remediation).

## 2. Learning objectives

By completing Module 1, learners can:

- Verify Wazuh agent enrollment, connectivity, and log-collection pipelines.
- Trace logs through Wazuh pre-decoding, decoding, field extraction, and rule evaluation.
- Author and validate parent/child, level-0 suppression, and frequency-correlated Wazuh rules.
- Investigate real-time FIM events (`added`, `modified`, `deleted`), file hashes, permissions, and ownership changes.
- Evaluate SCA policies (`all`/`any`/`none`), interpret API scores vs alert history, and remediate failing controls.
- Analyze Syscollector package inventory, CVE/CVSS findings, controlled RPM remediation, and baseline restoration.

## 3. Architecture diagram

```text
+-----------------------------------------------------------------------------------+
| Instructor-Controlled Shared Stack (infrastructure/docker-compose.yml, 127.0.0.1) |
|                                                                                   |
|  +------------------+     TCP 1514/1515     +------------------+                  |
|  | wazuh.agent (001)| --------------------> |                  |   Filebeat       |
|  | lab-linux-agent  |                       |  wazuh.manager   | ------------+    |
|  +------------------+                       |     4.14.11      |             |    |
|                                             |  API :55000      |             v    |
|  +------------------------------+  1514/15  +------------------+   +------------+ |
|  | lab06-vulnerable-endpoint    | -------->                        | wazuh.     | |
|  | (002, profile: lab06)        |                                  | indexer    | |
|  +------------------------------+           +------------------+   | :9200      | |
|                                             | wazuh.dashboard  | <-+------------+ |
|                                             | https://...:9443 |                  |
+---------------------------------------------+------------------+------------------+

+-----------------------------------------------------------------------------------+
| Isolated On-Demand Utility Containers (profile: tools, network_mode: none)       |
|                                                                                   |
|  lab-provisioner ---> datasets/cohorts/<cohort-id>/students/                      |
|                  ---> answer_key_generator/keys/cohorts/<cohort-id>/ (separate)   |
|  lab-grader      ---> grading/reports/<cohort-id>/<student-id>/<lab-id>/          |
|  lab-validator   ---> tests/ (automated regression suite)                         |
+-----------------------------------------------------------------------------------+
```

## 4. Six-lab navigation

| # | Lab Directory | Title | Key Wazuh Capability | Guide Links |
|---:|---|---|---|---|
| 1 | [01-Agent-Monitoring-and-Log-Collection](01-Agent-Monitoring-and-Log-Collection/README.md) | Agent Monitoring and Log Collection | Agent enrollment, `/var/log/lab/auth.log`, rule `5710` | [Student](01-Agent-Monitoring-and-Log-Collection/student-guide.md) · [Instructor](01-Agent-Monitoring-and-Log-Collection/instructor-guide.md) · [Assessment](01-Agent-Monitoring-and-Log-Collection/assessment/assessment.md) |
| 2 | [02-Log-Analysis-and-Decoders](02-Log-Analysis-and-Decoders/README.md) | Log Analysis and Decoders | Built-in decoders, `lm_lab02_custom_app_fields`, `wazuh-logtest` | [Student](02-Log-Analysis-and-Decoders/student-guide.md) · [Instructor](02-Log-Analysis-and-Decoders/instructor-guide.md) · [Assessment](02-Log-Analysis-and-Decoders/assessment/assessment.md) |
| 3 | [03-Rules-and-Alert-Generation](03-Rules-and-Alert-Generation/README.md) | Rules and Alert Generation | Custom rule tree (`100310`–`100315`), frequency & source correlation | [Student](03-Rules-and-Alert-Generation/student-guide.md) · [Instructor](03-Rules-and-Alert-Generation/instructor-guide.md) · [Assessment](03-Rules-and-Alert-Generation/assessment/assessment.md) |
| 4 | [04-File-Integrity-Monitoring](04-File-Integrity-Monitoring/README.md) | File Integrity Monitoring | Real-time `syscheck`, hashes, permissions, UID/GID (`554`/`550`/`553`) | [Student](04-File-Integrity-Monitoring/student-guide.md) · [Instructor](04-File-Integrity-Monitoring/instructor-guide.md) · [Assessment](04-File-Integrity-Monitoring/assessment/assessment.md) |
| 5 | [05-Security-Configuration-Assessment](05-Security-Configuration-Assessment/README.md) | Security Configuration Assessment | Custom SCA policy (`logmanthan_lab05_sca_v1`), 20% -> 100% remediation | [Student](05-Security-Configuration-Assessment/student-guide.md) · [Instructor](05-Security-Configuration-Assessment/instructor-guide.md) · [Assessment](05-Security-Configuration-Assessment/assessment/assessment.md) |
| 6 | [06-Vulnerability-Detection](06-Vulnerability-Detection/README.md) | Vulnerability Detection | Syscollector, CTI `CVE-2023-38545`, RPM upgrade & baseline reset | [Student](06-Vulnerability-Detection/student-guide.md) · [Instructor](06-Vulnerability-Detection/instructor-guide.md) · [Assessment](06-Vulnerability-Detection/assessment/assessment.md) |

## 5. Repository structure

- `01-Agent-Monitoring-and-Log-Collection/` .. `06-Vulnerability-Detection/`: Self-contained lab documentation, `config/`, `scripts/`, `sample-data/`, `assessment/`, and `validation/` evidence.
- `infrastructure/`: [`docker-compose.yml`](infrastructure/docker-compose.yml), utility [`Dockerfile`](infrastructure/tools/Dockerfile), Wazuh Manager/Indexer/Dashboard templates, and agent `ossec.conf` configs.
- `scenario_generator/`, `answer_key_generator/`, `grading/`: Standard-library Python modules for deterministic student scenarios, isolated answer keys, and automated grading.
- `datasets/`: Tracked schema templates ([`datasets/README.md`](datasets/README.md)) and Git-ignored generated/cohort outputs.
- `scripts/`: Shared stack lifecycle, health, provisioning, grading, reset, and validation scripts (`*.sh`, `*.ps1`).
- `tests/`: Automated regression suite (`53` unit tests).
- `integration/`: CyberRange handover docs, [`lab-manifest.json`](integration/cyberrange/lab-manifest.json), and LogManthan integration contract.
- `docs/`: Deployment, infrastructure, resource, security, provisioning, grading, validation, and handover guides.

## 6. Prerequisites & infrastructure requirements

- **Container host**: Linux host with Docker Engine & Compose v2 (or Windows with Docker Desktop Linux/WSL 2 backend).
- **Compute & storage**: Minimum 4 CPU cores, 8 GB RAM, 50 GB free disk, and `vm.max_map_count=262144`.
- **Optional local Python**: Python 3.10+ (standard library only; no third-party dependencies in [`requirements.txt`](requirements.txt)).
- **Pinned images**: `wazuh/wazuh-manager:4.14.11`, `wazuh/wazuh-indexer:4.14.11`, `wazuh/wazuh-dashboard:4.14.11`, `wazuh/wazuh-agent:4.14.11`, `wazuh/wazuh-certs-generator:0.0.5`, `python:3.12.12-alpine3.22`.

See [`docs/resource-requirements.md`](docs/resource-requirements.md) and [`docs/infrastructure.md`](docs/infrastructure.md).

## 7. Quick-start installation

On Linux:

```bash
sudo sysctl -w vm.max_map_count=262144
chmod +x scripts/*.sh
bash scripts/setup.sh
```

On Windows PowerShell:

```powershell
.\scripts\initialize-secrets.ps1
```

`setup.sh` / `initialize-secrets.ps1` create three distinct random hexadecimal passwords in a Git-ignored `.env` file and render runtime Wazuh configurations and TLS certificates without committing secrets.

## 8. Docker deployment

Start the shared stack (add `-EnableLab06` or `ENABLE_LAB06=1` to include the optional Lab 6 agent `002`):

```bash
# Linux
bash scripts/start.sh
ENABLE_LAB06=1 bash scripts/start.sh
bash scripts/health.sh
bash scripts/validate-labs.sh
```

```powershell
# Windows PowerShell
.\scripts\start.ps1
.\scripts\start.ps1 -EnableLab06
.\scripts\health.ps1
```

- Local Dashboard URL: `https://localhost:9443` (bound to `127.0.0.1` only; self-signed TLS warning expected).
- Routine stop (preserves Docker volumes and alert history): `bash scripts/stop.sh` or `.\scripts\stop.ps1`.
- Destructive volume cleanup (never routine): `CONFIRM_CLEANUP=DELETE_WAZUH_LAB_VOLUMES bash scripts/cleanup.sh`.

See [`docs/deployment-guide.md`](docs/deployment-guide.md).

## 9. Lab execution

Each lab operates in two complementary modes:

- **Instructor-led live demonstrations** on the shared reference stack (`wazuh.agent` `001` or `lab06-vulnerable-endpoint` `002`), using the validation, event-generation, and reset scripts inside each lab's `scripts/` directory or `bash scripts/reset-lab.sh <lab02..lab06> --confirm`.
- **Individual student investigations** using synthetic JSON scenario and question packs.

Run the full automated regression suite locally or via the `lab-validator` container:

```powershell
python -m unittest discover -s tests -v
```

## 10. Student provisioning

Provision a full 50-student × 6-lab cohort (300 datasets, 300 assessments, 300 separate instructor keys) using the isolated `lab-provisioner` container:

```bash
bash scripts/provision-students.sh \
  --student-id student-001 \
  --students 50 \
  --seed 20261207 \
  --cohort-id soc-2026-01
```

- Student packs: `datasets/cohorts/<cohort-id>/students/<student-id>/lab01..lab06/` + `cohort-manifest.json`
- Instructor keys: `answer_key_generator/keys/cohorts/<cohort-id>/<student-id>/lab01..lab06/answer-key.json`
- Single-lab development generation: `python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261203 --students 2`

See [`docs/student-provisioning-guide.md`](docs/student-provisioning-guide.md).

## 11. Assessment and grading

Grade a student JSON submission against the isolated instructor key:

```bash
bash scripts/grade-student.sh student-001 lab06 soc-2026-01 /srv/secure-submissions/student-001/lab06.json
```

Or locally in Python:

```powershell
python -m grading.grade --student-id lab03-student-101 --lab-id lab03 --answers path\to\submission.json
```

Grading reports are saved under `grading/reports/` (Git-ignored). Keys belonging to another student or lab are rejected. See [`docs/grading-integration-guide.md`](docs/grading-integration-guide.md).

## 12. CyberRange integration

CyberRange integration documentation and the machine-readable consolidated manifest live in:

- [`integration/cyberrange/README.md`](integration/cyberrange/README.md)
- [`integration/cyberrange/lab-manifest.json`](integration/cyberrange/lab-manifest.json)
- [`docs/cyberrange-integration-guide.md`](docs/cyberrange-integration-guide.md)
- [`integration/logmanthan/README.md`](integration/logmanthan/README.md)

## 13. Security considerations

- All host-published ports (`1514`, `1515`, `514/udp`, `9200`, `9443`, `55000`) bind to `127.0.0.1` only.
- Utility containers (`lab-provisioner`, `lab-grader`, `lab-validator`) run with `network_mode: none`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, and no Docker socket mount.
- `.env`, private keys, TLS certificates, generated datasets, instructor answer keys, and grading reports are excluded by [`.gitignore`](.gitignore) and [`.dockerignore`](.dockerignore).
- **Important**: Student identity, authenticated API delivery, and cross-student authorization are **not** implemented yet; do not grant students shell, Docker, Dashboard, or key-directory access. See [`docs/security-and-isolation.md`](docs/security-and-isolation.md).

## 14. Troubleshooting

- Check service health: `.\scripts\health.ps1` or `bash scripts/health.sh`.
- Verify `vm.max_map_count=262144` if `wazuh.indexer` exits on startup.
- Port `9443` is used for Wazuh Dashboard to avoid conflicting with Keycloak on `8443`.
- Consult each lab's `troubleshooting.md` for lab-specific issues (`wazuh-logtest`, FIM baseline timing, SCA `not applicable` container checks, and Lab 6 CTI reconciliation).

## 15. Known limitations

- No CyberRange/LogManthan API, Keycloak authentication, submission API, or cross-student isolation test exists yet.
- Generated student JSON packs are not automatically ingested or searchable in Wazuh or LogManthan.
- Fresh-stack independent Linux server deployment and 50-concurrent-user application load tests remain pending (existing 5/10/25/50-thread checks tested only in-container grading function throughput).
- Lab 6 offline CTI snapshots are not redistributed; initial CVE matching requires Manager CTI access or an approved cached snapshot.

See [`docs/known-limitations.md`](docs/known-limitations.md) and [`docs/validation-report.md`](docs/validation-report.md).

## 16. Current readiness status

| Area | Status | Notes |
|---|---|---|
| Six Wazuh SIEM labs (`01`–`06`) | Completed & locally validated | Native captures, configs, guides, sample data, and reset/validation workflows included. |
| Docker Compose & utility packaging | Completed & validated | `wazuh/wazuh-*:4.14.11` + isolated `tools` image; verified with `compose config` and `tools` tests. |
| Scenario, answer-key & grading suite | Completed & verified | 53 automated regression tests pass; 50-student × 6-lab cohort provisioning & grading verified. |
| Independent Linux server & fresh stack | Pending | Next-phase operational validation. |
| CyberRange / LogManthan API integration | Pending | Handover contracts and `lab-manifest.json` delivered; auth, delivery, and 50-user load tests pending. |
