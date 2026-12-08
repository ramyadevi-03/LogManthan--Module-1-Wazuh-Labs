# Lab 1 Technical Design

## Components involved

- **Shared Wazuh stack** ([`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml)): `wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`, and `wazuh.agent` (`001`, `lab-linux-agent`), all pinned to Wazuh `4.14.11`.
- **Event generator**: `event-generator` service (`python:3.12.12-alpine3.22`, `tools` profile) invoked via [`scripts/generate-lab-event.ps1`](scripts/generate-lab-event.ps1) or `docker compose --profile tools run --rm event-generator`.
- **Offline scenario/key/grading pipeline**: [`../scenario_generator/generator.py`](../scenario_generator/generator.py), [`../answer_key_generator/generate.py`](../answer_key_generator/generate.py), and [`../grading/grade.py`](../grading/grade.py).

## Data flow

```text
event-generator
  -> shared volume lab-agent-logs (/var/log/lab/auth.log)
  -> wazuh.agent logcollector
  -> wazuh.manager (TCP 1514) ruleset evaluation (rule 5710 / level 5)
  -> Manager alerts.json -> Filebeat -> wazuh.indexer -> wazuh.dashboard (127.0.0.1:9443)
```

## Relevant Wazuh configuration

- Agent configuration: [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf) tails `/var/log/lab/auth.log` as `syslog`.
- Manager configuration: [`../infrastructure/wazuh-manager/config/wazuh_manager.conf`](../infrastructure/wazuh-manager/config/wazuh_manager.conf) loads bundled SSH rules (`5710`).
- All host-published ports bind to loopback (`127.0.0.1`) only. Dashboard/API access is instructor-only.

## Scenario generation

The scenario generator is independent of Docker and Wazuh. By default it creates deterministic records marked `synthetic_training_data`, with `generated_from_real_wazuh_capture: false`, validated against [`../datasets/templates/lab01.schema.json`](../datasets/templates/lab01.schema.json). When `--reference-alert` is supplied, the student event remains synthetic and individualized while the verified rule ID, severity, description, and log source are recorded in `reference_capture`.

## Expected evidence

| Record | Source |
|---|---|
| Reference agent metadata and captured alert | Wazuh `4.14.11` components, verified live on the development host |
| Student endpoint/event records | Python synthetic scenario generator; always synthetic |
| Student alert rule/severity/source | Reference capture when supplied, otherwise built-in training defaults |
| Questions and answer keys | Derived from each generated scenario |

## Lab-specific dependencies

- Shared Compose stack and scripts: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../scripts/`](../scripts/)
- Assessment specification: [assessment/assessment.md](assessment/assessment.md)
- Integration contracts: [`../integration/cyberrange/README.md`](../integration/cyberrange/README.md), [`../integration/logmanthan/README.md`](../integration/logmanthan/README.md)
