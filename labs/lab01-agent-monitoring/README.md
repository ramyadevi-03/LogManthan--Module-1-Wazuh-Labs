# Lab 1: Agent Monitoring and Log Collection

## Overview

Investigate endpoint inventory, agent connectivity, log-source configuration, and a harmless SSH authentication-failure alert. The local Docker stack includes one Wazuh Linux test agent. The scenario-generation tools provide separate, explicitly synthetic training records for student-specific exercises.

## Learning objectives

- Explain the role of a Wazuh agent and manager.
- Read endpoint name, agent ID, operating system, and connection status.
- Identify a configured log source and trace an event to its endpoint.
- Read the Wazuh rule ID and severity from an alert.

## Student materials

- [Student guide](student-guide.md)
- [Assessment](assessment.md)

The student exercise uses the scenario and questions under `datasets/generated/<student-id>/lab01/`. Answer keys are not in the student dataset.

## Instructor materials

- [Instructor guide](instructor-guide.md)
- [Technical design](technical-design.md)
- [Troubleshooting](troubleshooting.md)

The local scenario JSON is labelled `synthetic_training_data`. It is not a copy of a Wazuh alert. The live Compose validation registered agent `001` (`lab-linux-agent`) and collected a benign SSH authentication-failure event from `/var/log/lab/auth.log`; Wazuh generated and indexed rule `5710` at severity `5`. Optional `--reference-alert` input grounds generated scenario rule/source facts in that capture while preserving synthetic per-student records and provenance.
