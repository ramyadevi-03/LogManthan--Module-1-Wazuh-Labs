# Lab 1 assessment

The generated assessment contains single-answer multiple-choice, exact-text, and numeric questions. Every item has a unique ID, a declared type, and one expected answer stored only in the instructor key. MCQ options use unique option IDs, and the correct option is derived from the associated scenario fact.

The grader assigns equal weight to each valid question, compares text answers after trimming surrounding whitespace and case-folding, and parses numeric answers as integers. Missing, unknown, and malformed answers are reported as incorrect; unknown question IDs are reported separately and do not increase the score. Scores range from zero to one hundred (or zero when there are no questions).

The standalone interface is:

```powershell
python -m grading.grade --student-id student-001 --lab-id lab01 --answers submission.json
```

Submission format:

```json
{
  "Q01": "B",
  "Q02": "001"
}
```

The JSON result includes per-question outcomes, counts, score, and the student/lab identifiers. It does not expose correct answers in student-facing scenario/question files. Protect instructor answer-key storage and grading access in any centralized deployment.
