# Security and Isolation Status

## Controls present

- Wazuh services publish ports only on loopback; no public bind is configured.
- The Lab 6 vulnerable endpoint is behind the optional `lab06` Compose profile and has no published ports.
- Utility containers have no network, Docker socket, Linux capabilities, or writable root filesystem. The grader mounts instructor keys read-only; only the instructor provisioner can write the key mount.
- `.env`, private certificate/key extensions, runtime credentials, generated student data, answer keys, and grading reports are ignored by Git.
- Reset and cleanup scripts have explicit confirmations. A lab reset preserves alert history and named volumes; volume cleanup requires a separate exact confirmation string.

## Isolation not implemented

There is no student identity provider, authenticated dataset API, per-student server account, submission database, grade API, or cross-student authorization test. Local file permissions and sibling student/key directories only reduce accidental exposure for the local operator; they do not prove one student cannot access another student's data or grades. Do not grant students host shell, Docker, Dashboard, Manager API, or Indexer credentials. Until an authenticated delivery layer exists, student-specific isolation is **not complete**.

Generated files are not automatically indexed or searchable in Wazuh/LogManthan. Live shared-endpoint modifications and resets are instructor-controlled because they affect the common deployment.

## Release checks

Before release, review `git status --ignored`, inspect the exact release file list, scan for secrets, confirm `.env` and certificates are absent, and ensure the key path is not tracked. Do not commit credentials, runtime data, generated student keys, or grading reports.

## Proposed version-controlled release contents

Include source code and tests under `scenario_generator/`, `answer_key_generator/` (Python only), and `grading/`; sanitized lab guides, policy/rule/decoder fixtures, scripts, and verified evidence under the six numbered lab directories (`01-Agent-Monitoring-and-Log-Collection/` through `06-Vulnerability-Detection/`); non-secret Compose and Wazuh configuration templates under `infrastructure/`; shared Linux and PowerShell scripts under `scripts/`; `.env.example`, `.gitignore`, `.dockerignore`, `requirements.txt`, and the repository/deployment/integration documentation. Review every live evidence capture for host-specific identifiers before publication.

Exclude `.env`, private certificates and keys, runtime-rendered credential files, Docker volumes, instructor keys, generated cohort/student packs, grading reports, and temporary validation output. Existing release contents are currently untracked because the repository has no commits; nothing was staged, committed, or pushed in this phase.
