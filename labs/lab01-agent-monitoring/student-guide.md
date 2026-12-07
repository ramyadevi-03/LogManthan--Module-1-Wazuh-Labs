# Student guide: Agent Monitoring and Log Collection

## Goal

Use the provided scenario and questions to identify monitored endpoints and understand how one log event becomes an alert.

## Steps

1. Open your assigned `scenario.json` and `questions.json`. Do not look for instructor files.
2. In `scenario.json`, find the endpoint records. Compare each endpoint's `status`, `agent_id`, `hostname`, `ip_address`, and operating-system fields.
3. Locate the endpoint marked disconnected. Use its host name and IP address to answer the related questions.
4. Find the event and note its `log_source` and `originating_agent_id`.
5. Match the event's originating agent ID to the endpoint list.
6. Read the alert's `rule_id` and `severity`. These values are provided as training evidence.
7. Submit answers using the question IDs. For multiple-choice questions submit the option ID (for example, `B`); for text or number questions submit the requested value.

The supplied records are synthetic training data, not live Wazuh output. Your instructor may separately demonstrate the local Wazuh dashboard.
