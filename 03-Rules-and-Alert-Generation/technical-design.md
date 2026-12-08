# Lab 3 Technical Design

## Components involved

- Shared Wazuh `4.14.11` Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Upstream Lab 2 custom decoder (`lm_lab02_custom_app_fields`) and companion rule (`100210`) from [`../02-Log-Analysis-and-Decoders/config/`](../02-Log-Analysis-and-Decoders/config/).
- Lab 3 rule tree ([`config/custom_rules.xml`](config/custom_rules.xml)) mounted at `/var/ossec/etc/rules/120_lab03_rules.xml`.
- Capture and validation helpers under [`scripts/`](scripts/).

## Data flow

```text
reference agent
  /var/log/lab/lab03/events.log
    -> agent syslog localfile
    -> existing Wazuh Manager
    -> Lab 2 lm_lab02_custom_app_fields decoder
    -> Lab 3 custom rule tree
    -> Manager alerts.json
    -> existing Filebeat / Wazuh Indexer
    -> existing Dashboard (localhost:9443)
```

The new source is independent of `/var/log/lab/auth.log` and `/var/log/lab/lab02/events.log`. The rules are read-only bind-mounted from this repository at `/var/ossec/etc/rules/120_lab03_rules.xml`; no manual edit in a running container is required. The Docker images, credentials, networks, and named volumes remain those of the existing pinned Wazuh 4.14.11 deployment.

## Rule relationships

Rule 100210 from Lab 2 remains unchanged. Lab 3 parent 100310 depends on 100210 and is limited to application names beginning `lab03-`. This keeps Lab 2's existing application examples on 100210 while allowing the Lab 3 hierarchy to match its own events.

Rules 100311–100314 are children of 100310. They use Wazuh's dedicated `<action>` and `<status>` rule options to evaluate decoder fields. `<field name="action">` is invalid because `action` is a static Wazuh field; the Manager configuration test exposed and verified this constraint. The frequency child uses `<if_matched_sid>100311</if_matched_sid>`, `frequency="4"`, `timeframe="60"`, and the Wazuh-supported `<same_source_ip />` option.

IDs 100310–100315 were checked against both `/var/ossec/etc/rules` and the bundled Wazuh ruleset before installation. Lab 2 ID 100210 was not changed.

## Evidence and provenance

- `validation/verified-builtin-rules.json`: installed rule source captured from the running Manager, including source file and XML.
- `validation/verified-rule-testing-outputs.json`: native `wazuh-logtest` transcripts, phase fields, rules, groups, compliance mappings, and alert outcomes.
- `sample-data/rule-test-inputs.json`: controlled, synthetic input sequence. The elapsed-time sequence includes three 21-second arrival delays; its total 63 seconds exceeds the configured timeframe.
- Generated student records use synthetic hostnames, RFC1918 addresses, usernames, applications, and event times. Their expected outputs are constructed from the verified native reference and are labeled `synthetic_expected_output_based_on_verified_reference`; they are not represented as actual Wazuh alerts.
- `validation/verified-indexed-alerts.json`: actual controlled reference-agent event verified in both Manager `alerts.json` and the Indexer. It records rule `100315`, level `10`, agent `001`, the Lab 3 log location, decoder fields, and source-separation checks.

## Packaging and deployment

- Compose mounts are repository-relative and read-only for Lab 3 rule, fixture, and script inputs.
- One shared Manager/Indexer/Dashboard and one reference agent serve the local lab; there are no per-student agents.
- Dashboard, Indexer, and Manager administration ports remain bound to loopback as in the existing deployment.
- The reference agent's `/var/ossec/etc` is persisted in the named `lab-agent-config` volume so its enrollment identity survives container recreation. Event files use the separate `lab-agent-logs` volume; the Lab 3 reset rotates only its own event file.
- Required images are pinned to `wazuh/wazuh-manager:4.14.11`, `wazuh/wazuh-indexer:4.14.11`, `wazuh/wazuh-dashboard:4.14.11`, and `wazuh/wazuh-agent:4.14.11`. The optional event-generator profile uses `python:3.12.12-alpine3.22`. Scenario generation, grading, and tests use Python's standard library.
- Local port bindings are loopback-only: `1514/tcp` for agent events, `1515/tcp` for enrollment, `514/udp` for syslog, `55000/tcp` for the Manager API, `9200/tcp` for the Indexer, and `9443/tcp` for the Dashboard. A CyberRange deployment must define its own authenticated ingress and restrict service-to-service traffic; do not expose the Indexer or Manager API publicly.
- `.env` and instructor keys are ignored by Git. Student outputs are separate from the configured instructor key root.
- `scripts/reset-lab03.ps1` rotates only the dedicated Lab 3 event file. It does not remove volumes or index history.
- Scenario generation and grading ([`../scenario_generator/lab03.py`](../scenario_generator/lab03.py), [`../answer_key_generator/lab03.py`](../answer_key_generator/lab03.py), [`../grading/grade.py`](../grading/grade.py)) run offline using Python standard library only.
- Future Linux/CyberRange handover can invoke the same Python generator, key builder, and grader. Authentication, per-student storage/index isolation, access controls, and concurrent-session validation remain integration work.

The host requirements are at least 4 CPU cores, 8 GB RAM, and 50 GB free disk; the local Docker engine reported approximately 7.6 GiB available to containers, and the Indexer reported `vm.max_map_count=1048576`. These are development-host observations, not a promise of capacity for a centralized cohort deployment. CyberRange sizing and network exposure must be agreed and load-tested separately.
