# Technical Design: Lab 2

## Data flow

```text
synthetic or controlled single-line log
  -> reference agent localfile (/var/log/lab/lab02/events.log)
  -> manager TCP 1514
  -> Wazuh Phase 1 pre-decoding
  -> built-in or custom decoder
  -> matching rule (if any)
  -> manager alerts.json
  -> Filebeat / Wazuh Indexer
  -> instructor Dashboard / API
```

Student-specific scenario JSON, questions, and expected decoded output are generated offline by the standard-library Python package. They are clearly marked synthetic and are not injected as actual Wazuh agent records.

## Reproducible container configuration

- Wazuh components remain pinned to `4.14.11`; the existing Compose project, named volumes, credentials, and loopback Dashboard port `9443` are reused.
- The agent configuration adds only `/var/log/lab/lab02/events.log` as a syslog input. Lab 1's `/var/log/lab/auth.log` is unchanged.
- The repository-managed [custom decoder](custom_decoder.xml) and [companion rule](custom_rule.xml) are mounted read-only into the Manager at startup. No manual edit inside a running container is required.
- `wazuh_manager.conf` enables both the Wazuh bundled and `etc/` decoder/rule directories. The decoder uses a parent match on program `lmapp`, then a strict child prematch requiring all named fields before extracting `srcuser`, `srcip`, `app`, `action`, and `status`.
- Rule `100210` has level `3` and matches only `lm_lab02_custom_app_fields`. It exists to make the controlled custom event visible in `alerts.json` and the Indexer; it does not change default decoders or define broad detection behavior.
- `scripts/lab02_logtest_capture.py` uses the native interactive `wazuh-logtest` program inside the Manager. It records Phase 1, Phase 2, and Phase 3 for each sample. `scripts/lab02_indexer_check.py` verifies a live custom-decoder alert without printing credentials.
- Compose references source files with paths relative to `infrastructure/docker-compose.yml`; there are no developer-machine absolute paths or build-time secrets.

## Decoder evidence

`verified-decoding-outputs.json` contains actual native Logtest transcripts captured against Wazuh `4.14.11`; its input lines are controlled synthetic examples. Representative results:

- `sshd`: `srcip`, `srcuser`; rule `5710`, level `5`.
- `sudo`: `srcuser`, `dstuser`, `command`, `pwd`, `tty`; rule `5403`, level `4`.
- `systemd`: decoder name; rule `40700`, level `0`, no alert.
- `web-accesslog`: HTTP status in field `id`, method in `protocol`, plus `srcip` and `url`; rule `31101`, level `5`.
- `lm_lab02_custom_app_fields`: custom field set; rule `100210`, level `3`.
- Missing required custom field: parent decoder only, no alert. Wrong program: no decoder, fallback rule `1002` level `2`, no alert.

The actual indexed reference-agent result is separate evidence: agent `001` (`lab-linux-agent`), source `/var/log/lab/lab02/events.log`, custom decoded fields, rule `100210` at level `3`.

## Student-data schema and isolation

The generator writes a scenario, questions, decoded-output examples, and assessment metadata to `datasets/generated/<student-id>/lab02/`. Each record identifies synthetic provenance and references the verified output file. Answer keys are written separately to `answer_key_generator/keys/<student-id>/lab02/`; the student-facing pack contains no answer field or key file. The grading API checks both student and lab IDs before scoring.

Seeded generation is deterministic. The cohort-size check uses unique student outputs and a distinct temporary answer-key root; it creates no agents or virtual machines.

## Portability and next integration phase

Docker images, host prerequisites, published ports, and networking restrictions are documented in [infrastructure notes](../../docs/infrastructure.md). This remains one instructor/development Wazuh instance, not a multi-tenant deployment. Future CyberRange work must provide per-student authorization and data isolation across ingestion, search, dashboard, and grading; this lab does not implement Keycloak, tenant routing, shared-stack access controls, or concurrent-load certification.
