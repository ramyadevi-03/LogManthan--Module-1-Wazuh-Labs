#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env

usage() {
  echo "Usage: $0 STUDENT_ID LAB_ID COHORT_ID SUBMISSION.json" >&2
  exit 2
}
[[ $# == 4 ]] || usage
student_id="$1"
lab_id="$2"
cohort_id="$3"
submission="$(realpath "$4")"
[[ "$student_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ &&
   "$cohort_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || usage
[[ "$lab_id" =~ ^lab0[1-6]$ && -f "$submission" ]] || usage
report="$ROOT/grading/reports/$cohort_id/$student_id/$lab_id/grading-report.json"
mkdir -p "$(dirname "$report")"
compose --profile tools build lab-provisioner
compose --profile tools run --rm \
  -v "$submission:/tmp/answers.json:ro" \
  lab-grader \
  --student-id "$student_id" \
  --lab-id "$lab_id" \
  --answers /tmp/answers.json \
  --key-root "/app/answer_key_generator/keys/cohorts/$cohort_id" \
  --output "/grading/reports/$cohort_id/$student_id/$lab_id/grading-report.json"
