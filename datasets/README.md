# Datasets Directory Guide

This directory separates version-controlled schema templates from Git-ignored synthetic training datasets produced during single-lab development and cohort provisioning.

## Directory layout

```text
datasets/
  README.md                 # Tracked documentation (this file)
  templates/                # Tracked JSON schema templates (for example lab01.schema.json)
  generated/                # Git-ignored single-lab development packs (scenario_generator.generate)
  cohorts/                  # Git-ignored 6-lab cohort packs (scenario_generator.cohort)
    <cohort-id>/
      cohort-manifest.json
      students/
        <student-id>/
          lab01/
          lab02/
          lab03/
          lab04/
          lab05/
          lab06/
```

## Dataset categories

| Category | Path | Tracked in Git | Generator / Purpose |
|---|---|---|---|
| Dataset templates | `datasets/templates/` | Yes | Schema definitions such as [`templates/lab01.schema.json`](templates/lab01.schema.json). |
| Individual development datasets | `datasets/generated/` | No (`.gitignore`) | Created by `python -m scenario_generator.generate` for single-lab testing (`student-001`..`student-004`, `lab04-student-*`, `lab05-student-*`, `lab06-student-*`). |
| Cohort-generated student datasets | `datasets/cohorts/<cohort-id>/students/` | No (`.gitignore`) | Created by `python -m scenario_generator.cohort` or `scripts/provision-students.sh`. Produces all 6 labs per student plus `cohort-manifest.json` (for example `validation-50-20261207`). |
| Temporary validation artifacts | OS `$env:TEMP` / `/tmp` or `--output` test dirs | No | Used for isolated 50-student tests without overwriting `datasets/generated/` or existing cohorts. |
| Instructor-only answer keys | `../answer_key_generator/keys/` | No (`.gitignore`) | Kept completely separate from `datasets/`. Never copy keys into student directories. |
| Grading reports | `../grading/reports/` | No (`.gitignore`) | Output written by `grading.grade` / `scripts/grade-student.sh`. Instructor-only. |

## Preserving cohort and development data

- `scenario_generator.cohort` refuses to overwrite an existing `cohort-id` unless `--overwrite-existing` is explicitly supplied.
- `scenario_generator.generate` refuses to overwrite an existing student/lab directory unless `--overwrite-existing` is explicitly supplied.
- Do not commit anything under `datasets/generated/`, `datasets/cohorts/`, `answer_key_generator/keys/`, or `grading/reports/`.
