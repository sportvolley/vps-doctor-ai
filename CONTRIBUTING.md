# Contributing

Thanks for helping make VPS operations safer. Please discuss substantive changes in an issue first.

1. Fork the repository and create a focused branch.
2. Add reproducible tests using fixtures or mocks. Avoid real server logs, hostnames, IPs, credentials and reports.
3. Run `python3 -B -m unittest -v` locally.
4. Explain how the change handles unavailable checks and protects private data.
5. Open a pull request. Include expected behavior, tests and known limitations.

The command-line utility must remain read-only by default. No automatic service restarts, modifications or privileged access. New commands need fixed arguments, output filtering and timeouts. Keep dependencies minimal. Any optional network/AI adapter must be opt-in, preview what is sent, handle failures safely, and never execute model output.

Use only authorized systems for testing. Security vulnerabilities should follow [SECURITY.md](SECURITY.md).
