# Assessment: Lab 2

## Assessment approach

The generator derives thirteen questions directly from each student's scenario. It includes a multiple-choice decoder identification, exact-text field values, a numeric HTTP status, and identification of the malformed sample. The correct answer for each item is unique within that student's dataset.

Question categories:

| IDs | Skill | Response type |
|---|---|---|
| Q01 | Identify the SSH decoder | Multiple choice (option ID) |
| Q02–Q05 | Read pre-decoded hostname and built-in decoder fields | Exact text |
| Q06 | Read HTTP status | Numeric |
| Q07–Q09 | Read custom app, action, and status | Exact text |
| Q10 | Identify the sample that did not match the complete custom decoder | Exact text |
| Q11–Q13 | Identify pre-decoded timestamp/program name and raw systemd message | Exact text |

The questions never contain answers. Student scenario, question, decoded-output, and metadata files are saved under `datasets/generated/<student-id>/lab02/`. Instructor keys are stored separately under `answer_key_generator/keys/<student-id>/lab02/answer-key.json`, a Git-ignored location. Do not distribute that directory.

## Scoring and submission

Each question is worth one point. The score is the integer percentage of correct answers. Exact-text responses are compared to the generated key; numeric responses must parse as numbers; MCQ responses use the option ID. Missing answers receive `missing`, invalid values are incorrect, and unknown question IDs are returned separately.

From the repository root:

```powershell
python -m grading.grade --student-id student-001 --lab-id lab02 --answers path\to\submission.json
```

The JSON grading report is written under `grading/reports/`. The grader rejects a key whose student ID, lab ID, or scenario ID does not match the requested assessment, preventing cross-student key reuse.

## Provenance and integrity

The scenario's expected decoded values are synthetic, generated from verified Wazuh 4.14.11 behavior. Actual native `wazuh-logtest` transcripts are stored separately in [../validation/verified-decoding-outputs.json](../validation/verified-decoding-outputs.json). Real agent ingestion was validated independently; generated synthetic scenarios must not be presented as live alerts.

For 50-student validation, use a temporary scenario output and a separate temporary key directory:

```powershell
python -m scenario_generator.generate --student-id student-001 --lab-id lab02 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab02-students --answer-keys $env:TEMP\wazuh-lab02-keys
```
