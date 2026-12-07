# Known Limitations

- No CyberRange or LogManthan integration, student authentication, role authorization, submission API, grade API, or student-access cross-test exists.
- Shared Wazuh is instructor-operated only. Generated JSON is not searchable in Wazuh or LogManthan without future ingestion.
- No fresh isolated Compose deployment was performed. The current stack is Windows/WSL2; independent Linux server validation remains pending.
- Lightweight grading-function concurrency checks were run at 5/10/25/50 worker threads inside one utility container, with 300 grading jobs per level and no failures. These are not separate CLI/container jobs, nor a concurrent authenticated student service, Dashboard, API, or data-retrieval benchmark.
- Resource measurements are point-in-time host/container readings, not production peak benchmarks; actual volume sizes and growth require follow-up.
- The native Lab 6 test demonstrated current-state CVE records disappearing after package upgrade and returning after reset. It did not find a matching historical CVE alert or resolution alert in the queried alert index.
- CTI feed freshness requires Manager egress to Wazuh CTI. Offline mode uses cached feeds/evidence and may be stale.
- Student synthetic vulnerability packs focus on two selected CVE-2023-38545 package records. They do not reproduce the endpoint's full 82-record native vulnerability inventory.
- Cleanup intentionally removes project volumes only after explicit confirmation; backup/restore automation is not yet validated.
