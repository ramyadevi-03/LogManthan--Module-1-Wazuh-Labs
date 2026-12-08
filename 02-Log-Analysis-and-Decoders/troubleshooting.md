# Troubleshooting: Lab 2

## Compose reports missing variables

Use the existing credential file with every Compose invocation. Do not regenerate or replace it:

```powershell
docker compose --env-file .env -f infrastructure\docker-compose.yml ps
```

Never print or commit `.env`. The credential file and generated runtime credentials are Git-ignored.

## Manager or Dashboard is unhealthy

Run `.\scripts\health.ps1` and inspect only this project's services:

```powershell
docker compose --env-file .env -f infrastructure\docker-compose.yml ps
docker compose --env-file .env -f infrastructure\docker-compose.yml logs --tail 100 wazuh.manager wazuh.indexer wazuh.dashboard
```

Keep the Dashboard bound to loopback port `9443`. Confirm the Docker/WSL memory allocation and `vm.max_map_count` prerequisites in [infrastructure notes](../docs/infrastructure.md). Do not remove named volumes to troubleshoot.

## `wazuh-logtest` fails to load or decode the custom sample

Run `.\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1`. The Manager ruleset must include both the bundled and local `etc/decoders` and `etc/rules` directories. The repository-mounted custom XML files are read-only and the Manager must be recreated/restarted after Compose mount changes; do not edit files interactively in the container.

`wazuh-analysisd -t` may report warnings for optional AWS, audit, or IOC lists absent from this development image. These existing list warnings do not prevent the manager from starting or the Lab 2 decoder checks from passing; the validation script still fails on a non-zero configuration-check result.

Check that the valid custom line starts with program name `lmapp` and contains `user=`, `srcip=`, `app=`, `action=`, and `status=`. The strict child prematch requires all values. Missing a required field is expected to match the parent only. A different program name is expected not to match the custom decoder.

## Agent reports the Lab 2 file is missing

The log file must exist before Wazuh logcollector opens the configured source. Use `.\02-Log-Analysis-and-Decoders\scripts\generate-lab02-event.ps1`; on first run it creates the file, restarts only the reference agent, waits for health, and then appends the event. If doing this manually, create an empty `events.log` before restarting the agent.

## Custom event does not become an alert

Confirm the event was appended to `/var/log/lab/lab02/events.log`, the reference agent is Active, the custom decoder fields appear in the native Logtest result, and rule `100210` is loaded at level `3`. Wait for agent collection and run `.\02-Log-Analysis-and-Decoders\scripts\validate-lab02.ps1 -RequireIndexedAlert`. The Indexer query does not expose credentials and reports an error if no matching live event is present.

The systemd sample is an intentional exception: it matches rule `40700` at level `0`, so Wazuh reports the decoder/rule result but no alert.

## Dashboard responds with HTTP 401

An unauthenticated `/api/status` request returning HTTP `401` means the Dashboard endpoint is reachable and requires credentials. Use the authorized course account in the browser; the authenticated health script tests the service separately.

## Assessment or key mismatch

Check that student ID and lab ID match the generated directory and use the key under `answer_key_generator/keys/<student-id>/lab02/`. Never copy another student's key. For cohort tests, set both `--output` and `--answer-keys` to isolated temporary locations.
