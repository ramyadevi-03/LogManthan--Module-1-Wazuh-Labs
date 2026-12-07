# Lab 3 — Security Rules and Alert Generation

This lab teaches how Wazuh rules evaluate decoded events, assign a severity level, and decide whether an alert is generated. It uses the existing Wazuh 4.14.11 stack and the Lab 2 custom application decoder; it does not create another Wazuh instance or change built-in rules.

## What is included

- Four built-in log examples and their observed native Logtest results.
- A narrow Lab 3 rule tree for failed authentication, denied access, configuration changes, and routine health checks.
- Positive, negative, same-source, different-source, and outside-timeframe tests.
- Individualized student scenarios, expected structured outputs, 15 questions, and instructor-only answer keys.
- Windows PowerShell event, validation, and safe-reset scripts.
- Captured live alert evidence from the existing reference agent, verified in Manager `alerts.json` and the Indexer.

The complete native capture is [verified-rule-testing-outputs.json](verified-rule-testing-outputs.json). Installed built-in rule definitions are in [verified-builtin-rules.json](verified-builtin-rules.json). These are actual Wazuh 4.14.11 outputs generated from controlled synthetic lines. Student pack expected results are synthetic and explicitly cite these reference captures.
The separate [verified-indexed-alerts.json](verified-indexed-alerts.json) contains an actual indexed rule 100315 alert and confirms that mixed-source controls did not reach the same-source threshold.

## Start and validate

From the repository root in PowerShell:

```powershell
.\scripts\health.ps1
.\scripts\validate-lab03.ps1
```

The validator checks Manager configuration, actual native Logtest matches, custom field extraction, negative cases, and frequency behavior. It holds a Logtest process open for each sequence. The outside-timeframe test waits a total of 63 seconds between events so that event arrival—not merely the timestamp printed in a line—is outside the 60-second window.

The Dashboard remains local at <https://localhost:9443>. Use credentials issued by the instructor; do not put `.env` or answer keys in student packs.

## Student materials

See [student-guide.md](student-guide.md), [assessment.md](assessment.md), and the files under [samples/](samples/). Scenario generation and grading are described in [instructor-guide.md](instructor-guide.md).
