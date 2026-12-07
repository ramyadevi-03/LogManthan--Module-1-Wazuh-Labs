# Future CyberRange grading interface

Direct CyberRange integration is intentionally not implemented.

Proposed request:

```json
{
  "student_id": "student-001",
  "lab_id": "lab01",
  "submission": {"Q01": "A", "Q04": "2"}
}
```

The adapter must authenticate the caller, verify the caller is authorized for the student ID, load the matching instructor key from protected storage, call `grading.grade.grade_submission`, and return its JSON report. Do not accept an answer-key path or key contents from a student. The local CLI is for isolated development and is not an authenticated network service.
