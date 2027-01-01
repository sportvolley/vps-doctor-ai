# Security policy

VPS Doctor AI is an early-stage read-only diagnostic utility, not a security scanner, an incident-response guarantee, or an automatic system administrator.

## Trust boundaries

Local OS output and imported JSON may be attacker-controlled. The report schema accepts only bounded numeric metrics and boolean flags from a fixed allowlist; free text, paths, host identifiers, raw command output and credentials are discarded. Commands are selected from a fixed allowlist, use absolute executable paths and do not invoke a shell. Commands are bounded by a timeout, and imported reports by a size limit.

A fully compromised host can still falsify observations; results are evidence, not proof. The CLI never contacts a model or executes AI suggestions. Sharing is a separate action performed by the operator. Numeric metrics may still be sensitive; review before sharing.

## Supported version

The current development version is 0.1.0. Earlier revisions are not supported.

## Report a vulnerability

Use GitHub's private vulnerability reporting if enabled (Security tab). If it is unavailable, open a minimal issue asking for a private contact path. **Do not publish exploit details, secrets or real server reports in an issue.** Include a synthetic reproduction, version and impact. We will review reports and coordinate a fix without promising a particular response time.
