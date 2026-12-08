# Built-in Policy Reference: CIS Amazon Linux 2023

The running reference agent is Amazon Linux 2023 in a container. Its built-in policy is `cis_amazon_linux_2023`. Findings apply only to that container's observed files, services and available commands; they are not an assessment of the Windows/Docker host.

## Example: check 31139

The actual policy/API metadata identifies:

- **ID:** `31139`
- **Title:** Ensure SSH root login is disabled.
- **Description:** `PermitRootLogin` specifies whether the root user can log in using SSH; the default is `no`.
- **Rationale:** Requiring named administrator accounts and escalation provides accountability and a clearer audit trail.
- **Condition:** `all`
- **Rules:** evaluate `sshd -T` for `PermitRootLogin no` and check `/etc/ssh/sshd_config` for the same setting.
- **Remediation:** set `PermitRootLogin no` in `/etc/ssh/sshd_config` or an applicable `sshd_config.d/*.conf` file.
- **Mappings:** CIS 5.2.7; CIS CSC v7 4.3; CIS CSC v8 5.4; CMMC v2.0 AC.L2-3.1.5, AC.L2-3.1.6, AC.L2-3.1.7 and SC.L2-3.13.3; ISO 27001:2013 A.9.2.3; NIST SP 800-53 AC-6(2), AC-6(5); PCI DSS v3.2.1 7.1, 7.1.1, 7.1.2 and 7.1.3; SOC 2 CC6.1 and CC6.3; MITRE technique T1021.

These details were read from the policy installed in the running agent and cross-checked with the authenticated Manager SCA API. The actual API result for this check was **not applicable** with reason `Invalid path or wrong permissions to run command 'sshd -T'`. The minimal agent container cannot execute this check as the policy expects. This result is an environment limitation, not evidence that the Windows host has insecure SSH settings.

The sanitized actual API object and policy summaries are preserved in [validation/verified-built-in-policy-check.json](validation/verified-built-in-policy-check.json). The custom Lab 5 checks are separate and use only controlled fixture files. Their actual initial and remediated results are in [validation/verified-initial-assessment.json](validation/verified-initial-assessment.json) and [validation/verified-post-remediation-assessment.json](validation/verified-post-remediation-assessment.json).
