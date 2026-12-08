# Lab 5 Troubleshooting

## Services are not healthy

Run `.\scripts\health.ps1` (or `bash scripts/health.sh`) and resolve shared-stack issues before running Lab 5. This lab does not start another Wazuh deployment. Check that the existing Dashboard still uses loopback port 9443.

## No custom policy appears in the API

Check agent logs for loading of `lab05_training.yml`, confirm the configured path `/opt/logmanthan-labs/lab05/policy/lab05_training.yml`, and verify that the policy is mounted read-only from `05-Security-Configuration-Assessment/config/lab05_training.yml`. Confirm SCA is enabled in the reference agent configuration. Do not edit files manually inside a running container; use repository-controlled Compose mounts and scripts.

## The assessment has stale results

The lab's operation script records scan-log counts before applying fixture changes. It restarts the reference agent and waits for both a completed scan and a policy evaluation to increase. Then `lab05_capture.py` polls the authenticated Manager API. Allow up to 240 seconds; if needed rerun `.\05-Security-Configuration-Assessment\scripts\validate-lab05.ps1 -WaitSeconds 360`.

Inspect the agent's recent SCA log messages and Manager agent status before retrying. Do not treat a successful container restart alone as proof that a new policy scan completed.

## Manager alert count differs from check count

This is expected. SCA alert history is generated for status changes and policy summaries, rather than one new alert for every check on every scan. Current policy/check state comes from the authenticated `/sca/{agent_id}` and `/sca/{agent_id}/checks/{policy_id}` API endpoints. Saved alerts are correlated by the captured scan ID and represent historical events.

## A check is not applicable

Check that the configured fixture path exists and has readable permissions inside the **agent container**. Some built-in policy checks depend on host services or commands missing from a minimal container. For example, built-in CIS check 31139 returned `not applicable` because `sshd -T` could not run in this container. Do not reinterpret that as a result about the Docker or Windows host.

## Generated scenario fails validation

Lab 5 generation requires both actual reference captures under `validation/` in this directory. Check that they carry the expected policy ID, agent ID and Wazuh version, and that the API score verification is true. Use distinct `--output` and `--answer-keys` directories for 50-student test runs. Never put instructor keys in student output.

## Historical Wazuh warnings

An earlier scan logged a non-fatal `Integration checksum failed` warning for the built-in CIS policy. Custom Lab 5 scans, API check results and rescans completed successfully. Treat this as a built-in policy warning, not a Lab 5 check failure; do not change unrelated policies just to suppress it.
