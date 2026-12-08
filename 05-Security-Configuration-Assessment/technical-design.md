# Lab 5 Technical Design

## Components involved

- Shared Wazuh `4.14.11` Manager, Indexer, Dashboard, and reference agent (`001`) from [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml).
- Policy and controlled fixtures: [`config/lab05_training.yml`](config/lab05_training.yml) and [`sample-data/fixtures/`](sample-data/fixtures/).
- Agent/Manager capture helpers: [`scripts/lab05_ops.py`](scripts/lab05_ops.py) and [`scripts/lab05_capture.py`](scripts/lab05_capture.py).

## Deployment

Lab 5 reuses the repository's existing Wazuh 4.14.11 Manager, Indexer, Dashboard and enrolled Linux reference agent. The Dashboard remains bound to loopback port 9443. No new Wazuh instance or privileged container access is introduced.

The agent mounts the custom policy read-only and mounts the Lab 5 fixture bundle/helper from repository-relative Compose paths. Fixture state is stored in the dedicated persistent `lab05-data` volume at `/opt/logmanthan-labs/lab05/live/`. A Lab 5 state operation replaces only files beneath that directory. The agent's existing enrollment/configuration is preserved.

## Relevant Wazuh configuration and SCA policy

The agent's `ossec.conf` enables SCA on start, sets a 12-hour scan interval, and adds `/opt/logmanthan-labs/lab05/policy/lab05_training.yml` to the policy list. The policy has unique ID `logmanthan_lab05_sca_v1` and ten check IDs, `105501`–`105510`. Check rules target only the sample files/directories in `/opt/logmanthan-labs/lab05/live/`.

All rules are file or directory checks; there are no `c:` command checks. Remote command execution is not enabled. Scan-on-start supports a reproducible scan trigger: the PowerShell wrapper applies a fixture state, restarts the reference agent, verifies scan-log progress, then retrieves results from the Wazuh API.

## Data flow and evidence pipeline

`validate-lab05.ps1` runs this flow for both initial and remediated states:

1. Confirm shared service health.
2. Provision the controlled fixture state using the mounted Python helper.
3. Restart the reference agent and wait for scan completion.
4. Authenticate to the Manager API using credentials already in the Manager container environment.
5. Retrieve the policy summary and check results; independently calculate the score.
6. Select Manager alerts in the actual scan time window; correlate Indexer records using the scan IDs.
7. Write sanitized evidence JSON in this directory.

The stored API response is the source of truth for current results. SCA alerts record status changes and summary events, so an alert count should not be treated as the current check count. Agent IPs are removed from saved alert evidence.

## Scenario generation and provenance

Reference captures are tagged `verified_wazuh_sca_api_results` and include the API summaries, check results, timestamps, score verification and captured alert objects. Student data from `scenario_generator/lab05.py` is synthetic; it validates generated configuration contents against the same rule semantics and records the paths and timestamps of the verified references. Synthetic results are never labeled as live agent scans.

## Lab-specific dependencies and operational boundaries

- Shared infrastructure and scripts: [`../infrastructure/docker-compose.yml`](../infrastructure/docker-compose.yml), [`../infrastructure/agents/ossec.conf`](../infrastructure/agents/ossec.conf), [`../scripts/`](../scripts/)
- Assessment & grading: [`assessment/assessment.md`](assessment/assessment.md), [`../answer_key_generator/lab05.py`](../answer_key_generator/lab05.py), [`../grading/grade.py`](../grading/grade.py)

- `generate-lab05-event.ps1 -State initial|remediated`: updates only the dedicated Lab 5 fixture state and restarts the reference agent.
- `remediate-lab05.ps1`: selects the remediated fixture state.
- `reset-lab05.ps1`: restores initial Lab 5 fixture state and rescans; does not delete Docker volumes, alerts, or other lab paths.
- `validate-lab05.ps1`: runs the full actual before/after capture.
- No script changes Wazuh credentials, the Docker stack topology, or policies for earlier labs.
