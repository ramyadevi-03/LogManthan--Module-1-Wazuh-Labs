# Lab 4 Assessment

The generator creates 15 questions for each student. They cover filenames/paths, content hashes, deletion, permission changes, number of modification events, observed Wazuh rule/severity, hostname, UID, and a post-restart event.

## Student-facing files

Each pack contains:

- `scenario.json`: file states and ordered operations.
- `fim-alerts.json`: synthetic expected FIM records with explicit provenance.
- `questions.json`: prompts only; answers are not embedded.
- `assessment-metadata.json`: student/lab/scenario identifiers and question count.

No answer key is included in the student pack.

## Instructor key and grading

The key is generated directly from the same scenario and written separately:

```text
answer_key_generator/keys/<student-id>/lab04/answer-key.json
```

Grade an answer submission:

```powershell
python -m grading.grade --student-id lab04-student-001 --lab-id lab04 --answers path\to\submission.json
```

Supported answer types are exact text and numeric. The answer key captures the generated file/hash values and the rule metadata derived from verified Wazuh reference alerts. The grader rejects a key belonging to another student or lab.

## 50-student validation

Do not use the normal generated-data or key locations for a cohort-scale test. Isolate both destinations:

```powershell
python -m scenario_generator.generate --student-id lab04-student-001 --lab-id lab04 --seed 20261204 --students 50 --output $env:TEMP\wazuh-lab04-students --answer-keys $env:TEMP\wazuh-lab04-keys
```

The synthetic packs are reproducible with the same seed. No actual Wazuh agents are created.
