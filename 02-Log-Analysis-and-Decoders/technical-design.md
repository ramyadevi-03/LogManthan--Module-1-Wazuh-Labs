# Technical Design: Lab 2

## Components involved

- **Shared Wazuh stack** ([`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml)): Wazuh `4.14.11` Manager, Indexer, Dashboard, and reference agent (`001`).
- **Lab 2 decoder and companion rule**: [`config/custom_decoder.xml`](config/custom_decoder.xml) and [`config/custom_rule.xml`](config/custom_rule.xml), mounted read-only into `wazuh.manager`.
- **Validation and capture utilities**: [`scripts/lab02_logtest_capture.py`](scripts/lab02_logtest_capture.py) and [`scripts/lab02_indexer_check.py`](scripts/lab02_indexer_check.py), orchestrated by [`scripts/validate-lab02.ps1`](scripts/validate-lab02.ps1).

## Data flow

```text
synthetic or controlled single-line log
  -> reference agent localfile (/var/log/lab/lab02/events.log)
  -> manager TCP 1514
  -> Wazuh Phase 1 pre-decoding
  -> built-in or custom decoder (lm_lab02_custom_app / lm_lab02_custom_app_fields)
  -> matching rule (100210 / level 3)
  -> manager alerts.json
  -> Filebeat / Wazuh Indexer
  -> instructor Dashboard (127.0.0.1:9443) / API
```

## Relevant Wazuh configuration

- Agent config ([`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf)) monitors `/var/log/lab/lab02/events.log` as syslog without altering Lab 1's `/var/log/lab/auth.log`.
- Manager config ([`../infrastructure/wazuh-manager/config/wazuh_manager.conf`](../infrastructure/wazuh-manager/config/wazuh_manager.conf)) includes `etc/decoders` and `etc/rules`.
- [`config/custom_decoder.xml`](config/custom_decoder.xml) uses a parent decoder on program `lmapp`, then a strict child prematch requiring all five fields before extracting `srcuser`, `srcip`, `app`, `action`, and `status`.
- [`config/custom_rule.xml`](config/custom_rule.xml) defines narrow companion rule `100210` (level `3`) scoped to `lm_lab02_custom_app_fields`.

## Scenario generation

[`../scenario_generator/lab02.py`](../scenario_generator/lab02.py) and [`../answer_key_generator/lab02.py`](../answer_key_generator/lab02.py) generate deterministic synthetic scenarios (`scenario.json`, `decoded-outputs.json`, `questions.json`, `assessment-metadata.json`) and separate instructor keys. Every record is marked `synthetic_training_data` and references `02-Log-Analysis-and-Decoders/validation/verified-decoding-outputs.json`.

## Expected evidence

- Native Logtest capture: [`validation/verified-decoding-outputs.json`](validation/verified-decoding-outputs.json) (all 7 positive and negative cases).
- Live reference-agent verification: indexed alert from `/var/log/lab/lab02/events.log` with `lm_lab02_custom_app_fields`, rule `100210`, level `3`.

## Lab-specific dependencies

- Shared infrastructure & scripts: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../scripts/`](../scripts/), [`../docs/infrastructure.md`](../docs/infrastructure.md)
- Downstream dependency: [Lab 3](../03-Rules-and-Alert-Generation/README.md) reuses `lm_lab02_custom_app_fields` and rule `100210` as the parent for its rule hierarchy.
