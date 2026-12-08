# Student Guide: Log Analysis and Decoders

## Delivery model

- **Instructor-controlled live demonstration**: Your instructor runs the shared Wazuh stack (`https://localhost:9443`) and demonstrates live decoding and alert indexing on reference agent `001` (`lab-linux-agent`). Students do not have individual Wazuh endpoints or Docker access.
- **Student dataset investigation**: You analyze your assigned synthetic training files (`scenario.json`, `questions.json`, and `decoded-outputs.json`) under `datasets/generated/<student-id>/lab02/` (or your cohort delivery path). Do not access instructor answer keys.

## Exercise 1: Identify the raw log parts

Open each sample in [sample-data/samples/](sample-data/samples/):

- `linux-auth.log`
- `system-service-sudo.log`
- `systemd-service.log`
- `apache-access.log`
- `custom-app.log`

For each line, mark the timestamp, hostname, program/application name, and message. Do not assume that every value in the message will become a decoded field.

## Exercise 2: Read pre-decoding

Open the corresponding entry in [validation/verified-decoding-outputs.json](validation/verified-decoding-outputs.json) or your `decoded-outputs.json`. In the **Phase 1** transcript, find:

- `timestamp`
- `hostname`
- `program_name`

These are pre-decoder metadata. The remaining message text is passed to the decoder stage.

## Exercise 3: Read built-in decoder output

Compare the **Phase 2** fields with the raw SSH, sudo, systemd, and Apache lines. Record the decoder name and the fields actually extracted. For example, an SSH input exposes a source IP and source username, while a sudo input exposes the invoking and destination users and command.

In **Phase 3**, note the rule ID and level if present. A decoded event is not necessarily an alert: the systemd sample matches decoder `systemd` and rule `40700` at level `0`, so it does not generate an alert.

## Exercise 4: Analyze the custom application format

The valid custom line follows this shape:

```text
Dec 04 09:13:15 lab-linux-agent lmapp: user=labuser srcip=10.12.4.26 app=ledger action=login status=failed
```

The expected child decoder is `lm_lab02_custom_app_fields`. Compare the extracted `srcuser`, `srcip`, `app`, `action`, and `status` values with the raw text.

Compare it with `custom-malformed.log`, which omits `status`. The parent (`lm_lab02_custom_app`) may recognize the program name, but the child decoder must not match and must not emit the complete set of fields. `custom-wrong-program.log` demonstrates an input that does not match the custom decoder's program name.

## Exercise 5: Investigate your individualized logs

1. Read `scenario.json`, `questions.json`, and `decoded-outputs.json` in your student folder.
2. Match every question to the raw sample and its Phase 1, Phase 2, or Phase 3 result.
3. Submit answers using the question IDs and the expected value types. MCQ answers are option IDs; exact-text and numeric answers must use their requested form.
4. Save the submission as JSON, for example:

```json
{
  "Q01": "A",
  "Q02": "lm-l2-0000-example",
  "Q06": 401
}
```

Your instructor grades the submission with the separate answer key. Missing answers are reported as missing; unknown question IDs are not counted as correct.

## What not to infer

- Decoder output and alert generation are different processing stages.
- A rule level of `0` is shown as rule metadata, not a generated alert.
- The real reference-agent event is evidence that Wazuh collected and indexed this format. Your personalized dataset itself is labelled synthetic.
