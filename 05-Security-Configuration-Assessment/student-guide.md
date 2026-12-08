# Student Guide: Security Configuration Assessment

## Goal

Use Wazuh SCA results to find unsafe settings in a small set of **fictional training files**, correct selected values, and confirm the next scan reports improvement. These are sample settings only: they do not control or represent the host's real SSH server, user accounts, or application.

## Delivery model

- **Instructor-controlled live demonstration**: Your instructor operates the shared Wazuh stack (`https://localhost:9443`) and applies fixture state changes on reference agent `001`. Students do not have individual live endpoints or Docker host access.
- **Student dataset investigation**: You analyze your assigned synthetic pack (`scenario.json`, `assessment-results.json`, and `questions.json`) derived from verified Wazuh reference captures.

## 1. SCA in plain language

Security Configuration Assessment compares configuration against a policy. A policy contains checks, each with a unique ID, a title, rules and a result. A check can pass, fail, or be not applicable when its input is unavailable or cannot be evaluated.

- `all`: every listed rule must match.
- `any`: at least one listed rule must match.
- `none`: none of the listed rules may match.

SCA assesses configuration. Vulnerability detection instead identifies known vulnerable software or packages; one does not replace the other.

The score shown here is the percentage of passed checks out of all checks. A failed result is a lead to investigate, not proof that a system has been compromised.

## 2. Open the training policy and fixtures

The policy is [config/lab05_training.yml](config/lab05_training.yml). Its checks inspect the files mounted under `/opt/logmanthan-labs/lab05/live/`. The matching initial fixtures are in [sample-data/fixtures/initial/](sample-data/fixtures/initial/), and example secure values are in [sample-data/fixtures/remediated/](sample-data/fixtures/remediated/).

The policy checks training examples for SSH options, password policy values, application debug/logging/transport settings, a default-account setting, and the existence of a sample security file and directory. No commands are run by the custom policy.

## 3. Run and review a scan

Ask your instructor to run the reference validation, or on an authorized instructor host run:

```powershell
.\05-Security-Configuration-Assessment\scripts\validate-lab05.ps1 -WaitSeconds 240
```

The actual saved reference results show 2 passed and 8 failed checks initially (20%), followed by 10 passed and 0 failed (100%) after remediation. Your student scenario is individualized synthetic data and may have different initial failures.

For each failed check:

1. Read the check title, description, rationale, and remediation.
2. Locate its sample configuration path.
3. Explain which value did not meet the policy.
4. Propose a change to the training fixture only.
5. Compare the next scan and identify the check's state transition.

Do not edit Wazuh policy rules to force a pass. Do not edit actual host or service configuration.

## 4. Generate an individual practice pack

```powershell
python -m scenario_generator.generate --student-id lab05-student-001 --lab-id lab05 --seed 20261205 --students 2
```

Open the student's files beneath `datasets/generated/<student-id>/lab05/`. The questions do not include answers. Do not distribute instructor key files. When you need to repeat the same scenario, use the same student ID, seed, and generator version.

## 5. Submit answers

Answer all 15 questions in the expected JSON format supplied by the instructor. The grading utility compares exact text and numeric answers; preserve exact policy/check IDs and numeric scores. Ask the instructor to provide the submission filename and run command for your cohort.

## Important distinction

The `validation/verified-*.json` files in this lab directory are sanitized actual reference captures from a containerized Wazuh agent. Per-student scenario files are synthetic training records generated from those validated references. Neither is an assessment of the Windows or Docker host.
