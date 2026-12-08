# Consolidated Validation Report

## Lab status

All six lab modules and student/instructor materials are present. Labs 1–5 retain their previously captured native Wazuh evidence and focused workflows: Lab 1 agent/log/alert; Lab 2 Logtest, decoders and indexed alert; Lab 3 rules/negative cases; Lab 4 FIM changes; Lab 5 native SCA policy and before/after scan. Lab 6 uses a dedicated Amazon Linux 2023 agent and native Syscollector/Vulnerability Detection.

Lab 6 reconciliation was re-run against active agent `002` within a bounded two-minute wait after package update and agent restart:

| State | RPMs on endpoint and indexed inventory | Agent state | Indexed vulnerability state |
|---|---|---|---:|
| Initial | curl-minimal and libcurl-minimal `8.0.1-1.amzn2023.0.1` | Active | 82 records, including two CVE-2023-38545 records |
| Remediated | Both `8.21.0-5.amzn2023.0.5` from Amazon Linux repository | Active | 0 records |
| Reset | Both returned to initial RPM versions | Active | 82 records restored |

The native CVE record identified Amazon Linux Security Center as the source, condition `Package less than 8.3.0-1.amzn2023.0.2`, CVSS 3.1 8.1 / High. The 82 initial vulnerability documents group to 41 CVE IDs on `curl-minimal` and the same 41 on `libcurl-minimal`; no other package appears in the initial vulnerability inventory. The pre/post Syscollector captures both contain 116 package records, with 114 unchanged package versions and exactly the two curl RPMs changed. Therefore the 82-to-zero transition is consistent with the complete affected-package set in this capture; it is not evidence that every possible endpoint issue is cleared. `zlib` is not presented as vulnerable: no native record was verified for it. Current vulnerability inventory is distinct from alert history. A bounded search of `wazuh-alerts-*` for CVE-2023-38545 returned zero records; no resolution alert is claimed.

Actual sanitized captures are [verified-pre-remediation-inventory.json](../06-Vulnerability-Detection/validation/verified-pre-remediation-inventory.json) and [verified-post-remediation-inventory.json](../06-Vulnerability-Detection/validation/verified-post-remediation-inventory.json). Scanner startup/feed logs and Syscollector evaluation were observed; early indexer-connector retries occurred while services initialized.

The capture filenames identify phase, not chronological order: the fixed-package post-remediation capture is timestamped `2026-12-07T10:39:36Z`; after restoring the training baseline, Syscollector completed another evaluation and the pre-remediation capture was recorded at `2026-12-07T10:41:44Z`. The package versions and vulnerability counts in each capture determine its phase.

## Packaging and infrastructure

- Compose configuration validates with `tools` and optional `lab06` profiles.
- The Linux provisioning script generated 50 student directories (`student-001` through `student-050`), 300 datasets, 300 assessments, and 300 instructor keys in 32.85 seconds under WSL2. Student files: 8,574,818 bytes; keys: 382,607 bytes. Manifest counts matched; no answer-key files were found in student directories.
- The Linux grading script graded a correct Lab 6 submission **15/15 (100%)** from the isolated key tree.
- Cohort output refuses overwrite by default; `--overwrite-existing` is an explicit opt-in tested against a named cohort. Same-seed scenario IDs matched across all six labs.
- Cohort utility, grader, and test runner are containerized; they do not mount the Docker socket and run with no network.
- The Linux Bash scripts passed `bash -n`; `validate-labs.sh` passed in WSL2, including **53 automated tests**. The Linux health script reported the existing stack responsive. Cleanup/reset guard tests rejected unsafe requests without deleting data.
- Fresh independent Wazuh deployment/restart-persistence test was not run due host resource headroom. Linux server portability remains pending; validation used WSL2/Docker Desktop.
- Student delivery/API isolation is not implemented or tested.
- Dataset generation and grading are CLI operations. No concurrent authenticated retrieval or Dashboard load test was performed.

The full local regression suite passed **53 tests**, preserving the previous 48-test baseline and adding cohort safety/reproducibility coverage. No concurrent authenticated retrieval or Dashboard load test was performed.

## Additional grading, reconciliation, and release checks

- The pinned utility image processed all 300 student/lab packs against their separate keys. All 300 correct submissions scored 100%; all-wrong submissions scored 0%; all 300 partial submissions returned the expected intermediate score; and all 300 empty submissions were marked missing with 0%. The run checked 4,100 question/answer mappings and confirmed student, lab, scenario, and key identities.
- Cross-student and cross-lab key mismatches, unsafe IDs, and a non-object submission were rejected. The actual grading CLI rejected invalid JSON and a JSON array with nonzero exit status and did not write reports for either malformed input.
- Lightweight concurrency used 300 jobs per level inside a single grading utility container with 5, 10, 25, and 50 worker threads. Wall times were 0.531s, 0.374s, 0.340s, and 0.369s; failures were zero at every level. Process peak RSS was 20.7 MiB. This does not measure isolated processes, authenticated service load, Dashboard usage, or student retrieval.
- A read-only live Indexer query returned HTTP 200. The active vulnerable baseline contained 82 vulnerability documents for agent `002` and 116 package documents for that agent; the current package versions matched the vulnerable baseline. The archived post-upgrade capture records 116 packages and zero vulnerability documents after only the two curl package versions changed. Captured logs show Syscollector evaluation completed, the vulnerability database decompressed, the feed update completed, and a rescan was triggered after content update.
- A secret scan covered all 192 non-ignored release candidates, including the release manifest: zero credential-pattern or exact-local-`.env`-value matches, and zero private-key/credential/key/report paths. The utility image contained 116 files under `/app`; the image scan found zero private-key/answer-key/credential files and zero common private-key or token patterns. Rerun both scans after any further release edits.
