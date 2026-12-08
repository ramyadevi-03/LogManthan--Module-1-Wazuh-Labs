# Lab 3 Assessment

The pack generator creates 15 questions for each student. Multiple-choice options have unique IDs and text. Numeric and exact-text answers are generated from that student's scenario and the captured Wazuh 4.14.11 rule results. Instructor keys are written only under the configured key root.

The assessment covers:

- Built-in decoder, rule severity, and authentication-failure group.
- Custom decoder, parent and child rule IDs, source IP, and configuration-change severity.
- Level-0 routine behavior and an incomplete custom log.
- Frequency event count, configured threshold and timeframe, source IP, and the actual number of correlation-rule matches.

The threshold question deliberately separates four submitted events from the one observed rule 100315 match. The answer count comes from the live Wazuh Logtest reference output, not an assumption that every event creates a correlation alert.

To grade a JSON submission:

```powershell
python -m grading.grade --student-id lab03-student-101 --lab-id lab03 --answers submission.json
```

The grader reports per-question status, score, unknown question IDs, and missing answers. It rejects a key belonging to another student or lab. Never include an instructor key in a student submission directory.
