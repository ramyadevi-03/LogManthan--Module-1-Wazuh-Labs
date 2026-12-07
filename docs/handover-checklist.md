# Handover Checklist

## Before release

- [ ] Run `bash scripts/validate-labs.sh` on the target Linux host.
- [ ] Provision an isolated test cohort; verify 50 student directories, 300 lab packs/assessments, and 300 separate instructor keys.
- [ ] Verify deterministic regeneration and refusal to overwrite existing cohort data.
- [ ] Complete fresh-stack certificate, startup, enrollment, dashboard, and persistence checks in a separate project with adequate disk/RAM.
- [ ] Complete independent Linux validation and measure full-run resource/volume growth.
- [ ] Implement and cross-test authenticated per-student dataset, submission, and grade authorization.
- [ ] Decide CTI online/offline feed and update policy.
- [ ] Test backup and restore, retention, recovery, and alert-history expectations.
- [ ] Review all release paths and verify no `.env`, private certificate, runtime secret, key, report, or generated cohort data is tracked.
- [ ] Approve explicit resource targets and concurrency tests for the actual CyberRange APIs.

## Handover boundaries

- [ ] Keep shared Wazuh administration with instructors.
- [ ] Provide each student only their own generated dataset through the approved identity-aware service.
- [ ] Keep instructor keys outside student storage and network responses.
- [ ] Do not claim student isolation, CyberRange readiness, 50-user support, or ingestion until corresponding tests pass.
- [ ] Do not push or deploy until the repository owner authorizes it.
