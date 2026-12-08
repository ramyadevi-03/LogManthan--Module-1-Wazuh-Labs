# Lab 3 Troubleshooting

## Manager does not become healthy

Run `.\03-Rules-and-Alert-Generation\scripts\validate-lab03.ps1` and inspect `docker compose logs wazuh.manager`. Rule IDs 100310–100315 must be unique. For Wazuh static fields, use the dedicated rule tags such as `<action>` and `<status>`; `<field name="action">` is rejected by the Manager. After editing a mounted rule file, restart only `wazuh.manager` to reload it.

The current image emits 54 distinct non-fatal ruleset warnings because optional AWS, audit-key, and malicious-IOC lists are not present in this training configuration; some dependent bundled rules are consequently ignored. They are not Lab 3 rule errors when `wazuh-analysisd -t` succeeds and the Manager is healthy. The current validation reported them separately from the Lab 3 rules.

## No custom event match

- Confirm the agent has `/var/log/lab/lab03/events.log` and its `ossec.conf` has that exact source.
- Confirm each complete custom line contains `user`, `srcip`, `app`, `action`, and `status` in the Lab 2 decoder's expected order.
- Lab 3 application names must start with `lab03-`; this prevents the parent from replacing Lab 2's rule 100210.
- Run the native validator. It records the actual decoder and rule for each test.

## Frequency rule appears at a different point

Keep all events in one Logtest session. Rule 100315 is evaluated after four matches of 100311 within 60 seconds from one source IP. Three matches are below threshold. Events from two IPs do not share the same-source count. Logtest uses event arrival timing for this test; changing only the text timestamp does not model a 60-second wait. The supplied outside-timeframe test waits 21 seconds before each of the last three events.

## No alert appears in Manager or Indexer

Check `alerts.json` and the Indexer separately. A level-0 rule match is intentionally not an alert. Allow the indexer pipeline time to process events. For the live verification script, use a new source IP and username to avoid confusing an older alert with the current run.

## Dashboard or port

The existing Dashboard URL is <https://localhost:9443>. It is intentionally bound to loopback. Do not expose it publicly for this local lab. If the port is occupied, stop and resolve the existing service conflict rather than changing the shared deployment without instructor approval.

## Reset

Use `.\03-Rules-and-Alert-Generation\scripts\reset-lab03.ps1` (or `bash scripts/reset-lab.sh lab03 --confirm` on Linux). It only archives and clears `/var/log/lab/lab03/events.log`; it does not clear Wazuh alerts or delete any volume.
