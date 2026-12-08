# Lab 5 Assessment

## Student questions

The generator produces 15 questions for each student scenario. It covers:

1. Custom policy ID.
2. Number of evaluated checks.
3. Initial passed count.
4. Initial failed count.
5. ID of the first failed check in the listed assessment.
6. Initial score.
7. The observed value for the first failed check.
8. Its recommended remediation.
9. Number of failed-to-passed transitions.
10. Remediated score.
11. Remaining failed checks.
12. Score improvement in percentage points.
13–14. The `any` condition and the file used by the approved logging-destination check.
15. The `none` condition used by the debug-mode check.

Questions and `assessment-results.json` are student-facing; the answer key is written separately under the instructor key root. Every answer is derived from the same generated scenario and its policy-evaluated configuration. The generator validator checks check results, counts, transitions and scores for internal consistency.

## Answer types and grading

Questions use exact-text and numeric answer types. IDs and configuration values should be copied exactly; numeric values should be supplied as numbers in the submission JSON. The shared `grading.grade` module checks the student ID and lab ID against the instructor key and returns correct/total counts and a percentage. A key for a different student is rejected.

Example:

```powershell
python -m grading.grade --student-id lab05-student-001 --lab-id lab05 --answers path\to\submission.json
```

## Verified reference answer facts

The actual reference capture had 10 checks, 2 passed, 8 failed and a 20% initial score. The remediated scan had 10 passed, 0 failed and a 100% score. Eight checks transitioned to passed, resulting in an 80 percentage-point increase. These are reference results, not guaranteed values in each individualized synthetic pack.
