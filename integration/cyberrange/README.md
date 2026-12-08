# CyberRange Handover and Integration Guide

Direct CyberRange API integration is **not implemented** in this repository. This document and the consolidated [lab-manifest.json](lab-manifest.json) describe the actual deployed CLI/Docker interfaces and the integration contract required for CyberRange handover.

## 1. Deploy the module

On a Linux host with Docker Engine, Docker Compose v2, OpenSSL, `curl`, `vm.max_map_count=262144`, at least 4 vCPU, 8 GB RAM, and 50 GB free disk:

```bash
bash scripts/setup.sh
bash scripts/start.sh            # or ENABLE_LAB06=1 bash scripts/start.sh
bash scripts/health.sh
bash scripts/validate-labs.sh
```

See [deployment-guide.md](../../docs/deployment-guide.md) and [infrastructure.md](../../docs/infrastructure.md).

## 2. Provision a cohort and assign unique student IDs

Provision deterministic 6-lab packs for a cohort using the isolated `lab-provisioner` container:

```bash
bash scripts/provision-students.sh \
  --student-id student-001 \
  --students 50 \
  --seed 20261207 \
  --cohort-id soc-2026-01
```

- Student IDs are derived sequentially from `--student-id` (for example `student-001` through `student-050`) and validated against `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
- Existing `cohort-id` destinations fail closed unless `--overwrite-existing` is explicitly supplied.
- Output manifest: `datasets/cohorts/<cohort-id>/cohort-manifest.json`.

## 3. Deliver lab evidence and retrieve assessment questions

Each student's folder `datasets/cohorts/<cohort-id>/students/<student-id>/` contains six subdirectories (`lab01`–`lab06`), each with:

- `scenario.json` (synthetic scenario data and provenance)
- `questions.json` (assessment prompts without answers)
- `assessment-metadata.json` (`student_id`, `lab_id`, `scenario_id`, `question_count`)
- Lab-specific evidence files where applicable (`decoded-outputs.json` for Labs 2–3, `fim-alerts.json` for Lab 4, `assessment-results.json` for Lab 5).

CyberRange must deliver only the authenticated student's own directory via a read-only API or isolated storage.

## 4. Submit answers and invoke automated grading

Student submission format (JSON object mapping question IDs to answers):

```json
{
  "Q01": "A",
  "Q04": 2
}
```

Instructor-side CLI grading via the isolated `lab-grader` container:

```bash
bash scripts/grade-student.sh student-001 lab01 soc-2026-01 /srv/secure-submissions/student-001/lab01.json
```

Programmatic entry point inside the tools image or Python runtime: `grading.grade.grade_submission(student_id, lab_id, submitted, key)`.

## 5. Expected grading output

`grading.grade` writes a JSON report to `grading/reports/<cohort-id>/<student-id>/<lab-id>/grading-report.json` (or `--output`):

```json
{
  "schema_version": "1.0",
  "student_id": "student-001",
  "lab_id": "lab01",
  "score": 100.0,
  "correct": 9,
  "total": 9,
  "results": [
    {"question_id": "Q01", "status": "correct", "submitted": "A"}
  ],
  "unknown_question_ids": []
}
```

Missing answers receive `"status": "missing"` (`submitted: null`), wrong or malformed answers receive `"status": "incorrect"`, and unknown IDs are reported separately without increasing score.

## 6. Student isolation and instructor-only answer-key protection

- Instructor keys are generated under `answer_key_generator/keys/cohorts/<cohort-id>/<student-id>/<lab-id>/answer-key.json`, outside `datasets/`.
- `scenario_generator.cohort` rejects overlapping or nested student/key roots and sets `0700` permissions on POSIX hosts.
- **Important**: File permissions alone do not enforce multi-user isolation. Never mount `answer_key_generator/keys/`, `grading/reports/`, `.env`, TLS private keys, or the Docker socket into student-accessible workloads.
- `grading.grade` enforces `key["student_id"] == student_id` and `key["lab_id"] == lab_id` and rejects non-object or malformed JSON.

## 7. Lab execution, reset, and lifecycle cleanup

- **Execution**: Live demonstrations on the shared stack are instructor-controlled (Dashboard on `127.0.0.1:9443`, accessed via SSH tunnel on remote Linux hosts). See [lab-manifest.json](lab-manifest.json) for each lab's validation command and required Docker profile (`lab06` for Lab 6).
- **Reset** (instructor-only, preserves alert history and Docker volumes):
  ```bash
  bash scripts/reset-lab.sh lab02 --confirm   # supports lab02..lab06
  ```
- **Routine stop** (preserves volumes): `bash scripts/stop.sh`
- **Destructive cleanup** (deletes persistent Docker volumes; requires exact confirmation):
  ```bash
  CONFIRM_CLEANUP=DELETE_WAZUH_LAB_VOLUMES bash scripts/cleanup.sh
  ```

## 8. Required CyberRange integration points and remaining work

The following integration work is **not implemented** in this repository and must be built and tested in the CyberRange integration phase:

1. Authenticated student identity and server-side student-to-`student_id` mapping (for example Keycloak).
2. Authorized per-student dataset and `questions.json` delivery API.
3. Authenticated submission endpoint that derives `student_id` from caller identity and loads the matching key from protected storage before calling `grading.grade.grade_submission`.
4. Authorized grade-retrieval API and audit logging (without logging secrets or answer keys).
5. Cross-student authorization testing and true 50-concurrent-user load/retrieval testing on an independent Linux host.
6. CTI feed online/offline distribution policy and volume backup/restore automation.

See also [docs/cyberrange-integration-guide.md](../../docs/cyberrange-integration-guide.md), [docs/security-and-isolation.md](../../docs/security-and-isolation.md), and [docs/handover-checklist.md](../../docs/handover-checklist.md).
