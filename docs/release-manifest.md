# Proposed Initial Git Release Manifest

Status: prepared for owner review only. No files have been staged, committed, or pushed.

## Intended source files

The initial commit should include the current non-ignored source and documentation files in these groups:

- Root: `.dockerignore`, `.env.example`, `.gitignore`, `README.md`, `requirements.txt`.
- Scenario, key-generation, grading, and tests: `scenario_generator/*.py`, `answer_key_generator/*.py`, `grading/*.py`, `tests/*.py`.
- Labs: all six numbered lab directories (`01-Agent-Monitoring-and-Log-Collection/` through `06-Vulnerability-Detection/`), including guides, `config/`, `scripts/`, `sample-data/`, `assessment/`, and `validation/` reference evidence.
- Datasets: `datasets/README.md` and `datasets/templates/**`.
- Integration contracts: `integration/logmanthan/**` and `integration/cyberrange/**` (including `lab-manifest.json`).
- Shared operations: `scripts/*.ps1` and `scripts/*.sh`.
- Handover documentation: `docs/*.md`, including this manifest.

The initial candidate inventory contained 191 non-ignored files before this manifest was added. The current inventory has 192 candidates; `docs/.gitkeep` is an empty, redundant placeholder and is intentionally excluded because the Markdown files already keep `docs/` in Git. That leaves 191 intended release files. Regenerate the exact inventory immediately before staging with:

```bash
git ls-files --others --exclude-standard
```

Review the output manually. The number is not a substitute for checking each candidate and its provenance.

## Excluded from version control and release artifacts

- `.env` and other populated environment files.
- Private keys, certificates, runtime credential files, and generated certificate directories.
- Agent enrollment credentials and runtime data.
- `answer_key_generator/keys/**`, including cohort instructor keys.
- `datasets/generated/**`, `datasets/cohorts/**`, and other generated student packs.
- `grading/reports/**`.
- Docker runtime data and persistent volumes.
- Local virtual environments, caches, and temporary validation files.

The ignore rules in `.gitignore` and `.dockerignore` must be rechecked whenever paths or packaging change. The final 192 non-ignored candidates were scanned with no sensitive paths or secret-pattern matches; the pinned utility image was scanned separately. Repeat both checks against the candidate tree before staging if it changes.

## Release checks

Before the initial commit:

1. Run `git status --short --branch` and inspect every untracked candidate.
2. Re-run the local secret scan and `git check-ignore -v` for environment files, private certificates, instructor keys, generated cohort data, and grading reports.
3. Rebuild and scan the utility image after any source/context change; verify that no keys, credentials, or runtime certificates enter it.
4. On a Linux checkout, verify that `scripts/*.sh` are executable (`chmod +x scripts/*.sh`) and run `bash -n scripts/*.sh`.
5. Confirm that only this manifest's intended source/documentation files are staged. Do not add runtime datasets, secrets, keys, reports, Docker volumes, or generated files.
