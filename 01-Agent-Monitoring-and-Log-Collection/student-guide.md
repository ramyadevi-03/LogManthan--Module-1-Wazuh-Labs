# Student Guide: Agent Monitoring and Log Collection

## Goal

Use your assigned synthetic scenario and questions to identify monitored endpoints and trace how a single log event becomes a Wazuh alert.

## Delivery model

- **Instructor-controlled live demonstration**: Your instructor operates the single shared Wazuh stack (`https://localhost:9443`) and triggers controlled log events on the reference agent (`001`, `lab-linux-agent`). Students do not have individual live Wazuh agents or Docker host access.
- **Student dataset investigation**: You investigate your own deterministically generated JSON dataset (`scenario.json` and `questions.json`) supplied for your student ID.

## Steps

1. Open your assigned `scenario.json` and `questions.json` (under `datasets/generated/<student-id>/lab01/` or your cohort delivery folder). Do not look for instructor files.
2. In `scenario.json`, inspect the `endpoints` records. Compare each endpoint's `status`, `agent_id`, `hostname`, `ip_address`, and `os` fields.
3. Locate the endpoint marked `disconnected`. Use its hostname and IP address to answer the related questions.
4. Find the event in `events` and note its `log_source` and `originating_agent_id`.
5. Match the event's `originating_agent_id` back to the endpoint inventory list.
6. Read the alert's `rule_id` and `severity`. These values are provided as training evidence.
7. Submit answers using the question IDs. For multiple-choice questions submit the option ID (for example, `B`); for text or numeric questions submit the requested value.

The supplied records are synthetic training data (`synthetic_training_data`), not live Wazuh output from a personal endpoint.
