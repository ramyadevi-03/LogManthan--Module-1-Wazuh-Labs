# CyberRange Integration Contract

This is a proposal for a later integration. No CyberRange or LogManthan API, login, ingestion, authorization, or deployment behavior is assumed or implemented here.

## Delivery contract

An instructor provisioning run produces a cohort manifest and one directory per student. Each student directory contains six lab subdirectories with `scenario.json`, `questions.json`, and any lab-specific student-visible evidence. Student files are explicitly synthetic unless their provenance states otherwise. The instructor key tree is separate and must never be mounted into a student workload.

Recommended integration inputs:

- Authenticated student identity mapped server-side to an immutable student ID.
- Instructor-approved cohort ID and deterministic seed.
- Provisioning result manifest with schema version, scenario IDs, lab IDs, and question counts.

Recommended student submission: JSON object mapping question IDs to answers; the caller must supply authenticated student identity and authorized cohort/lab context separately. Never let a submission choose a key path or student ID trusted by the grader without server-side authorization.

## Required platform responsibilities

CyberRange must provide authenticated identity, cohort membership, server-side authorization, per-student dataset delivery, submission ownership, grade visibility rules, audit logging, and secure key custody. Dataset delivery should use a read-only API or isolated storage; do not grant student access to the Docker host, Docker socket, Compose files, Manager API credentials, Indexer credentials, or shared agent controls.

This repository does not ingest generated JSON into Wazuh or LogManthan. Student packs are not searchable in either product unless a future, explicitly authorized ingestion integration is built and validated. The shared live Dashboard is instructor-controlled, not an individualized student UI.

## Proposed API-neutral exchange

1. Instructor requests a cohort; the integration service provisions packs and stores the manifest.
2. Authenticated student requests a lab; the service checks cohort membership and returns only that student's files.
3. Student submits answers to a server endpoint bound to authenticated identity.
4. Grading service loads the matching instructor key from a non-student namespace and returns a grade to the authorized student/instructor roles.
5. Audit events record access and grading actions without recording secrets or answer keys.

Agree on schema versions, retention, retries, idempotency, privacy, and concurrent access limits with the CyberRange owners before implementation.
