# Lab 1 technical design

## Components and data flow

The local Docker Compose stack pins manager, indexer, dashboard, and test-agent images to Wazuh 4.14.11. The manager and indexer use persistent named volumes. Host-published services bind to loopback only. The official Wazuh 4.14.11 single-node deployment convention is the basis for the TLS certificate layout.

The Linux agent tails `/var/log/lab/auth.log` and sends events to the manager on TCP 1514. The controlled event generator writes a harmless SSH authentication-failure-shaped test line to a shared named volume. The manager applies its installed ruleset and forwards alerts to the indexer. Dashboard/API access is for local instructor demonstration, not student access.

The scenario generator is independent of Docker and Wazuh. By default it creates deterministic records marked `synthetic_training_data`, with `generated_from_real_wazuh_capture: false`. It can optionally accept a sanitized Wazuh alert JSON record: the student event is still synthesized and its endpoint identity is individualized, while the verified rule ID, severity, description, and log source are reused. In that case provenance includes `generated_from_real_wazuh_capture: true` and a compact `reference_capture` record. The answer-key generator derives assessment items from the resulting scenario. Instructor keys are stored separately and ignored by Git.

## Record provenance

| Record | Source |
|---|---|
| Reference agent metadata and captured alert | Wazuh components, verified live on the development host |
| Student endpoint/event records | Python synthetic scenario generator; always synthetic |
| Student alert rule/severity/source | Wazuh capture when supplied, otherwise the built-in training defaults |
| Questions and answer keys | Derived from each generated scenario |

Never label a generated scenario event as a real Wazuh alert. Reference data is used only to ground generated training facts. Preserve the source timestamp and reference metadata, and keep any raw capture distinct from the generated student records.

## Integration seam

The future LogManthan integration can call the generator with a stable student ID/lab ID/seed and ingest the student scenario into a tenant-scoped dataset. CyberRange may call the grading module through the JSON interface in `integration/cyberrange/README.md`. Before centralized use, implement authenticated per-student authorization at the ingestion, storage, dashboard, answer-key, and grading layers. A local folder convention is not an access-control boundary.
