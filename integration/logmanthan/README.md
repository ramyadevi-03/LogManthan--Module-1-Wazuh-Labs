# Future LogManthan integration contract

No LogManthan repository or service is modified by this project.

The future adapter should accept a validated `student_id`, `lab_id`, seed, and generated dataset reference; publish only that student's scenario and questions into a tenant-scoped data path; and avoid sending the instructor key to student-facing services. Identity should be established by the central deployment (planned Keycloak integration), not trusted from a caller-supplied ID alone. The server must authorize every read/write and scope event ingestion, dashboards, resets, and grading records by authenticated student and course.

Before rollout, define authenticated APIs, key management, audit logging, retention, reset semantics, duplicate request/idempotency behavior, rate limits, and student-to-tenant mapping. Local filesystem paths in this repository are not security controls.

Generating 50 independent datasets is not a concurrency or access-isolation test. Validate 50 concurrent student sessions, Keycloak identity mapping, tenant-scoped ingestion/search, dashboard visibility, grading authorization, and reset behavior during the centralized integration phase.
