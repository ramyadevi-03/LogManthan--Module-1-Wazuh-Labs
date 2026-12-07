# LogManthan Wazuh Labs

Independent Wazuh SIEM training labs for the LogManthan AI SOC Certified Engineer course. This repository does not modify or depend on a LogManthan or CyberRange implementation.

## Status

- Lab 1 (Agent Monitoring and Log Collection): implemented and live-validated with one Wazuh 4.14.11 Linux reference agent.
- Lab 2 (Log Analysis and Decoders): implemented and live-validated using native Wazuh Logtest, built-in decoders, a repository-managed custom decoder, and indexed reference-agent alerts.
- Lab 3 (Security Rules and Alert Generation): implemented with native Wazuh Logtest evidence, narrowly scoped custom rules, and student-specific scenarios. Live Manager/Indexer alert validation is documented with captured evidence.
- Lab 4 (File Integrity Monitoring): implemented and live-validated with actual reference-agent file operations, Manager and Indexer evidence, and synthetic student scenarios based on verified Wazuh outputs.
- Lab 5 (Security Configuration Assessment): implemented and live-validated against controlled fixtures on the reference agent. Actual initial and remediated Wazuh API captures and scan-correlated alert evidence are included.
- Lab 6 (Vulnerability Detection): implemented with a dedicated optional endpoint. The 82 initial vulnerability records consist of 41 CVEs each for `curl-minimal` and `libcurl-minimal`; no other package had a vulnerability record in that capture. The two fixed Amazon Linux RPMs were indexed and the post-upgrade current vulnerability state was empty; reset restored the vulnerable baseline. This is not a claim of general endpoint clearance, and no matching indexed CVE alert was found.
- Docker deployment: manager, indexer, dashboard, and agent containers are healthy. A controlled event was collected and indexed as rule 5710, severity 5. The local dashboard is at `https://localhost:9443`.
- Student scenarios for Labs 1 and 2 are synthetic and clearly marked as such. Lab 2 expected outputs are derived from, but remain distinct from, the verified native Wazuh reference output.
- A Dockerized cohort utility provisions six synthetic labs per student without overwriting existing cohorts. It does not create Wazuh agents, implement student authentication, or ingest JSON into Wazuh.

## Requirements

- Python 3.10+ (standard library only) for optional local development; cohort generation, grading and regression validation are also available through the pinned Docker utility image.
- Docker Desktop with the Linux engine enabled, Docker Compose v2, 4 CPU cores, 8 GB RAM and 50 GB free disk for the Wazuh single-node stack.
- WSL 2 with `vm.max_map_count=262144` for Docker Desktop on Windows.

The development host is Windows 11 x64 with 15.73 GB RAM and 12 logical processors. Docker reports 7.622 GiB in its WSL VM; Windows free physical RAM was 2.07 GiB after startup, so additional resource headroom is limited. The dashboard uses loopback port 9443 to avoid an existing Keycloak listener on 8443. See [infrastructure validation notes](docs/infrastructure.md).

## Generate and grade training scenarios

From the repository root in PowerShell:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261203 --students 2
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 2
python -m scenario_generator.generate --student-id lab03-student-101 --lab-id lab03 --seed 20261204 --students 2
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 2
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2
python -m scenario_generator.generate --student-id lab06-student-001 --lab-id lab06 --seed 20261207 --students 2
python -m unittest discover -s tests -v
python -m grading.grade --student-id lab03-student-101 --lab-id lab03 --answers path\to\submission.json
```

Batch IDs are `student-001` and `student-002` when the supplied ID ends in a number. The same seed and arguments reproduce the same student files. Student scenarios and questions are written to `datasets/generated/`; answer keys are written separately to the ignored `answer_key_generator/keys/` directory.
The single-lab generator refuses to replace an existing student/lab pack by default; add `--overwrite-existing` only when intentionally regenerating that exact pack and its instructor key.
Lab 1 may be based on a verified Wazuh alert using `--reference-alert path\to\alert.json`; scenario events remain synthetic and provenance records the reference. Lab 2 generation writes student-visible scenario, question, decoded-output, and metadata files under `datasets/generated/<student-id>/lab02/`. Instructor keys are kept separately under the ignored `answer_key_generator/keys/` directory.

To check the 50-student generation path:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261203 --students 50 --output datasets/generated-50
```

For Lab 2 cohort checks, use separate temporary scenario and key roots so the existing instructor keys remain untouched:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab02-students --answer-keys $env:TEMP\wazuh-lab02-keys
```

Lab 3 50-student validation also uses separate temporary scenario and instructor-key roots:

```powershell
python -m scenario_generator.generate --student-id lab03-student-001 --lab-id lab03 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab03-students --answer-keys $env:TEMP\wazuh-lab03-keys
```

Lab 4 uses separate temporary output and key roots for a 50-student validation:

```powershell
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab04-students --answer-keys $env:TEMP\wazuh-lab04-keys
```

Lab 5 uses actual, checked-in Wazuh reference captures as provenance, while each student assessment and its file configurations are generated synthetic data. Use separate output and instructor-key roots for cohort validation:

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 50 --output $env:TEMP\wazuh-lab05-students --answer-keys $env:TEMP\wazuh-lab05-keys
```

## Start the local Wazuh stack

1. Enable Docker Desktop's Linux engine and configure `vm.max_map_count=262144` inside its WSL 2 environment.
2. Run `.\scripts\initialize-secrets.ps1` to generate three distinct cryptographic 64-character hexadecimal passwords in a Git-ignored `.env`.
3. Follow [docs/infrastructure.md](docs/infrastructure.md). `scripts\start.ps1` generates certificates and credential hashes using the pinned official tools. The Compose file uses loopback-only host bindings.
4. Run `.\scripts\start.ps1`, `.\scripts\health.ps1`, and `.\scripts\stop.ps1` from PowerShell.

The Lab 6 agent is optional: run `.\scripts\start.ps1 -EnableLab06` to include it. On Linux, use `bash scripts/setup.sh`, `bash scripts/start.sh`, and `bash scripts/health.sh`; set `ENABLE_LAB06=1` when starting Lab 6. See [docs/deployment-guide.md](docs/deployment-guide.md).

The local dashboard URL is [https://localhost:9443](https://localhost:9443) (self-signed certificate warning expected).

Do not use the development stack on a production host. No public bind addresses are configured.

## Lab 1

See [labs/lab01-agent-monitoring/README.md](labs/lab01-agent-monitoring/README.md) for student/instructor materials, dataset provenance, and assessment details.

## Lab 2

See [labs/lab02-log-analysis/README.md](labs/lab02-log-analysis/README.md) for the student and instructor guides, native decoder evidence, sample logs, custom decoder configuration, and validation commands. Run `.\scripts\validate-lab02.ps1`; add `-RequireIndexedAlert` to verify a live custom-decoder alert in the Indexer. Use `.\scripts\generate-lab02-event.ps1 -LogLine 'Dec 04 09:13:15 lab-linux-agent lmapp: user=labuser srcip=10.12.4.26 app=ledger action=login status=failed'` to append one harmless controlled event. `.\scripts\reset-lab02.ps1` rotates only the Lab 2 event file and retains an archive.

## Lab 3

See [labs/lab03-rules-and-decoders/README.md](labs/lab03-rules-and-decoders/README.md) for the guides, captured built-in rules and Logtest output, custom rule configuration, sample logs, and grading methodology. Run `.\scripts\validate-lab03.ps1` for Manager and native Logtest validation. The separate `.\scripts\generate-lab03-event.ps1` and `.\scripts\reset-lab03.ps1` scripts operate only on `/var/log/lab/lab03/events.log`; they do not delete alert history or Docker volumes.

## Lab 4

See [labs/lab04-file-integrity-monitoring/README.md](labs/lab04-file-integrity-monitoring/README.md) for all Lab 4 materials and actual reference evidence. Run `.\scripts\validate-lab04.ps1` to exercise file creation, modification, deletion, permission and ownership changes, then verify Manager/Indexer ingestion and agent restart persistence. `.\scripts\reset-lab04.ps1` removes only `lab04-*` files in the dedicated FIM directory; it preserves Docker volumes and alert history.

## Lab 5

See [labs/lab05-configuration-assessment/README.md](labs/lab05-configuration-assessment/README.md) for beginner-facing guides, the custom policy, controlled fixtures, and verified Wazuh API/Indexer captures. Run `.\scripts\validate-lab05.ps1` to apply the insecure fixture, capture the initial SCA scan, remediate only the Lab 5 fixture, rescan, and capture the before/after results. `.\scripts\reset-lab05.ps1` restores only the isolated Lab 5 volume to the initial training state; it does not delete alerts or Docker volumes.

## Lab 6

See [labs/lab06-vulnerability-detection/README.md](labs/lab06-vulnerability-detection/README.md) for the dedicated vulnerable endpoint, live Syscollector/feed evidence, remediation, synthetic CVE scenarios and grading. Run `.\scripts\validate-lab06.ps1` for package and vulnerability inventory capture. `.\scripts\reset-lab06.ps1` restores only the isolated Lab 6 endpoint to its controlled package state.

## Future integration

The `integration/logmanthan/` and `integration/cyberrange/` directories define later integration contracts only. Centralized identity, Keycloak, per-student data isolation, ingestion, dashboard access control, and concurrent-user validation are out of scope until the integration phase.

## Independent Linux testing server workflow

These commands assume the reviewed repository has been securely copied to `/opt/LogManthan-Wazuh-Labs`; do not clone from an unpublished or unapproved remote. The host needs Docker Engine, Compose v2, OpenSSL, curl, at least 4 CPU cores, 8 GB RAM and 50 GB free disk. Check capacity before deployment:

```bash
cd /opt/LogManthan-Wazuh-Labs
nproc
free -h
df -h .
docker version
docker compose version
sudo sysctl -w vm.max_map_count=262144
chmod +x scripts/*.sh
```

Initialize local secrets/certificates, start the instructor-controlled stack, and check readiness:

```bash
bash scripts/setup.sh
bash scripts/start.sh
bash scripts/health.sh
bash scripts/validate-labs.sh
```

`start.sh` runs setup as well, so the explicit setup step is safe to repeat. To include the dedicated Lab 6 endpoint, use `ENABLE_LAB06=1 bash scripts/start.sh` instead of the standard start command. Services bind to loopback; for a remote instructor Dashboard session, use an SSH tunnel such as `ssh -L 9443:127.0.0.1:9443 instructor@your-linux-host` rather than opening the Dashboard publicly.

Provision student data and grade a submitted JSON file with the isolated utility image:

```bash
bash scripts/provision-students.sh --student-id student-001 --students 50 --seed 20261207 --cohort-id soc-2026-01
bash scripts/grade-student.sh student-001 lab06 soc-2026-01 /srv/secure-submissions/student-001/lab06.json
```

Student packs are written to `datasets/cohorts/<cohort-id>/students/`; instructor keys remain under `answer_key_generator/keys/cohorts/<cohort-id>/`. The grading command is instructor-side and the submission path must not be exposed as a shared writable directory. Authentication, per-student delivery, and submission APIs are not implemented. Students investigate their own generated JSON pack through an approved delivery mechanism; JSON is not automatically ingested or searchable in Wazuh. Instructor-led live demonstrations use the guides under `labs/` and the shared reference stack. Do not give students Docker or reset access. `validate-labs.sh` checks Compose configuration, runs automated tests, and reports service status; it does not execute every lab's native live workflow.

After all users have finished, an instructor may reset one supported shared lab state, for example. Lab 6 must have been started with `ENABLE_LAB06=1`:

```bash
bash scripts/reset-lab.sh lab06 --confirm
bash scripts/stop.sh
```

Reset is instructor-only and affects the shared endpoint; coordinate it so it cannot interrupt students. Stop preserves volumes and alert history. Destructive cleanup is not routine shutdown and requires explicit confirmation:

```bash
CONFIRM_CLEANUP=DELETE_WAZUH_LAB_VOLUMES bash scripts/cleanup.sh
```

Student datasets and instructor keys are separate, and existing cohort IDs are refused unless `--overwrite-existing` is explicitly supplied. For delivery and security boundaries see [student provisioning](docs/student-provisioning-guide.md), [security and isolation](docs/security-and-isolation.md), and the [validation report](docs/validation-report.md).
