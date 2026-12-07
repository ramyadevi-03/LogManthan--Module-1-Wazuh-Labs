# Student Provisioning Guide

## Unified cohort generation

On Linux with Docker:

```bash
bash scripts/provision-students.sh \
  --student-id student-001 \
  --students 50 \
  --seed 20261207 \
  --cohort-id soc-2026-01
```

The pinned utility container generates IDs `student-001` through `student-050`, six lab packs per student (300 datasets and 300 assessments), 300 instructor keys, and `cohort-manifest.json`. The same arguments and unchanged reference captures reproduce scenario content. It refuses to overwrite an existing cohort/key destination by default. To explicitly replace a cohort, pass `--overwrite-existing`; both matching data and key directories are replaced together after staging the new output.

Student packs are under `datasets/cohorts/<cohort-id>/students/`. Keys are under `answer_key_generator/keys/cohorts/<cohort-id>/`, outside the student tree and Git-ignored. Provisioning does not create Wazuh agents or VMs.

The generator is synthetic-data provisioning. It does not create 50 Wazuh tenants, authenticate users, import files into Wazuh, or test a student-facing data API. Linux directory permissions are a local staging control only, not a substitute for application/API authorization.

## Delivery and modes

- **Instructor-led live demonstration:** instructor controls the single shared Wazuh stack and endpoint changes. Coordinate scans/resets; students must not receive Docker or administrator access.
- **Individual investigation:** deliver only each student's generated files through an authenticated CyberRange mechanism. That mechanism has not been implemented here.

Do not expose a shared writable directory to multiple student identities. Do not copy the cohort key tree into student storage.
