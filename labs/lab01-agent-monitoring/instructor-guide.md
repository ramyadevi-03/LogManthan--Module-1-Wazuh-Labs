# Instructor guide: Agent Monitoring and Log Collection

## Preparation

1. Read the repository [infrastructure guide](../../docs/infrastructure.md) and `.env.example`.
2. Start the isolated Docker stack only on a development host with Docker Desktop's Linux engine running.
3. Confirm service health with `scripts\health.ps1`.
4. Trigger one harmless event with `scripts\generate-lab-event.ps1`, then inspect the endpoint and alert through the Wazuh dashboard or API.
5. Generate each student's scenario and key using the same batch command. For reference-grounded scenarios, supply a sanitized Wazuh alert JSON file with `--reference-alert`:

   ```powershell
   python -m scenario_generator.generate --student-id student-001 --lab-id lab01 --seed 20261204 --students 2 --reference-alert path\to\alert.json
   ```

6. Give students only their `datasets/generated/<student-id>/lab01/` files. Keep `answer_key_generator/keys/` instructor-only.

## Expected outcomes

- The synthetic exercise has three endpoints: two connected and one disconnected.
- Agent IDs, hostnames, RFC 1918 addresses, source, event, and alert values vary deterministically by student and seed.
- The exercise questions are generated from each scenario; answer values are derived from those same records.
- `scenario.json` marks every generated event as synthetic. When a reference alert is supplied, its rule, severity, description, and log source are recorded as verified reference facts.

## Real Wazuh data

The Compose stack enrolled `lab-linux-agent` as agent `001` (Active, Wazuh 4.14.11; Linux on WSL2) and collected `/var/log/lab/auth.log`. The controlled test alert was indexed with rule `5710`, severity `5`, description `sshd: Attempt to login using a non-existent user`. The raw event used documentation-only address `192.0.2.44`. The manager alert is actual Wazuh output; the per-student scenarios generated from its reference values remain synthetic.
