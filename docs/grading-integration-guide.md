# Grading Integration Guide

## Local instructor grading

Submit a JSON object with question IDs as keys. Example:

```json
{"Q01":"student response","Q02":4}
```

On Linux, use the guarded helper (the script mounts the submission read-only and writes a report):

```bash
bash scripts/grade-student.sh student-001 lab01 soc-2026-01 submission.json
```

The grader checks student/lab ownership in the answer key, exact text (case-insensitive), numeric equality, missing answers, and unknown question IDs. A report is stored below `grading/reports/`; it contains results and submitted answers, so keep it instructor-only.

The grading command is an instructor-side CLI, not an authenticated network service. Do not expose Docker CLI or key mounts to students. A future API must derive the student identity from authentication, choose the key server-side, authorize report reads, rate-limit, and log requests.

## Validation and handling

Run the automated suite using `bash scripts/validate-labs.sh`. Validate submission JSON before grading and retain only the minimum required grade data. Never include answer keys in student downloads or log output. Test authorization separately after a CyberRange adapter exists; file separation alone does not establish student isolation.
