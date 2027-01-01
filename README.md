# 🩺 VPS Doctor AI

**A small, read-only Linux VPS health and security doctor.**  
Inspect your server, spot actionable risks and turn a privacy-filtered audit into an AI troubleshooting prompt — without granting an AI access to your server.

[![Tests](https://github.com/sportvolley/vps-doctor-ai/actions/workflows/tests.yml/badge.svg)](https://github.com/sportvolley/vps-doctor-ai/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Why?

Small VPS owners often operate several servers with limited RAM, disk space and time. Troubleshooting should start with evidence, not a destructive command. VPS Doctor AI collects a deliberately small set of read-only signals, prioritizes findings and supports human-approved remediation outside the tool.

| Checks | What you get |
|---|---|
| Resources | CPU count, load, memory availability, swap, root disk, uptime |
| Maintenance | Failed systemd units, cached APT update count, reboot marker |
| Security | Effective SSH authentication settings, Fail2Ban, UFW |
| AI hand-off | Validated numeric/boolean JSON and a structured prompt |
| Over time | Compare before/after snapshots without hostname or credentials |

No agents to install, no third-party Python dependencies, no telemetry, no automatic fixes, and no API keys needed. The tool **does not call a model**; you choose whether and where to share the optional AI prompt.

## Quick start

Requirements: Python 3.10+ on Linux (Ubuntu/Debian are the initial target). Python standard library only. Running unprivileged is recommended; inaccessible checks are reported as **unknown**, not healthy.

```bash
git clone https://github.com/sportvolley/vps-doctor-ai.git
cd vps-doctor-ai
python3 vps_doctor.py audit
```

Save a structured report locally (do not publish production reports):

```bash
umask 077
python3 vps_doctor.py audit --format json > before.json
python3 vps_doctor.py prompt before.json > review.txt
```

Review `review.txt`, then optionally paste it into your chosen AI assistant for an explanation. AI suggestions are advisory; this tool never executes them.

### Remote servers

Use an existing authorized SSH connection; no SSH credentials are collected by the utility. Keep the host-key check enabled and use only a host you manage.

```bash
umask 077
ssh admin@server.example python3 - audit --format json < vps_doctor.py > server-a.json
```

Repeat per host. Compare reports from the **same host** after an independently approved maintenance task:

```bash
python3 vps_doctor.py compare before.json after.json
```

Use `audit --strict` for exit code 1 on a critical finding (otherwise 0; input errors return 2). This is not a full monitoring solution.

## Try it without a VPS

The example below is **synthetic**, not production data. Try it on any system with Python:

```bash
python3 vps_doctor.py prompt examples/demo-report.json
python3 vps_doctor.py compare examples/demo-report.json examples/demo-after.json
```

Typical summary:

```text
[CRITICAL] disk: Root filesystem is 96% used.
  Next: Inspect large files and retention; preserve logs/backups before cleanup.
[CRITICAL] ssh: Default effective SSH configuration permits root password/interactive login.
  Next: Verify backup console and personal SSH keys before disabling password login.
```

## Security and accuracy

- No shell execution, package installation, restart, deletion, or configuration edits. Fixed commands only, with timeouts.
- No hostnames, IP addresses, process arguments, raw logs, usernames, private keys, or environment variables in the report. Metrics and booleans are allowlisted. Unknown and non-finite values become null.
- SSH checks use `sshd -T`, which may fail without privileges and does not evaluate every Match rule or provider/network restriction. Password/keyboard-interactive findings are prompts for review, not proof of exploitability.
- APT counts use cached package metadata, not a network refresh; the reboot marker is Debian/Ubuntu-specific. UFW and Fail2Ban are only individual controls, not a complete security assessment.
- This is a snapshot, not an incident-response or malware detection tool. A clean report cannot prove a system was never compromised.
- Even anonymous metrics may be operationally sensitive. Review before sharing and never commit real reports.

See [SECURITY.md](SECURITY.md) for the threat model and disclosure process.

## Development

```bash
python3 -B -m unittest -v
```

The initial release was tested using 16 unit tests, plus read-only Linux smoke tests of audit, prompt and comparison. The continuous integration workflow runs tests on a supported Python matrix. No real server metrics are included.

### Roadmap

- v0.1: local audit, JSON, prompt, compare, tests and documentation.
- v0.2: configurable thresholds, more distro adapters and clearer coverage summary.
- v0.3: opt-in local-model/hosted-model adapters, explicit sharing preview and redacted multi-host dashboard.
- Future: policy-based remediation plans with dry-run and explicit human approval; no autonomous root changes.

Contributions and reproducible bug reports welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

MIT license. Maintained by [sportvolley](https://github.com/sportvolley).
