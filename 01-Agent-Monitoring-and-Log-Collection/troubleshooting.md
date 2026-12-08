# Lab 1 troubleshooting

## Docker commands cannot reach the engine

Start Docker Desktop and select its Linux container engine. Check with `docker info`. On Windows, ensure the WSL 2 backend is available.

## Indexer exits during startup

Ensure at least 8 GB is available to Docker and configure `vm.max_map_count=262144` in the Docker Desktop WSL 2 environment. Check `docker compose -f infrastructure/docker-compose.yml logs wazuh.indexer`.

## Compose refuses to start

Copy `.env.example` to `.env`, set non-empty secrets, and generate the Wazuh certificates using the pinned official Wazuh Docker release procedure. Confirm no other service occupies ports 9443, 514/UDP, 1514, 1515, 55000, or 9200. The dashboard intentionally uses 9443 because this host already uses 8443.

## Agent is not connected

Check `docker compose -f infrastructure/docker-compose.yml logs wazuh.agent wazuh.manager`. Confirm manager enrollment port 1515 and event port 1514 are reachable on the Compose network, and that agent/manager versions match.

## No alert appears

Confirm the agent is healthy, check that `/var/log/lab/auth.log` exists inside the agent, and confirm the localfile stanza is active. The lab test message is benign and uses documentation-only source address `192.0.2.44`. Allow time for the agent to enroll and the manager to analyze the event.

## Grading cannot find a key

Run the scenario generator for the exact student and lab IDs first. Keys are stored separately in `answer_key_generator/keys/<student-id>/<lab-id>/answer-key.json`; do not move them into the student dataset directory. See [assessment/assessment.md](assessment/assessment.md) and [infrastructure notes](../docs/infrastructure.md).
