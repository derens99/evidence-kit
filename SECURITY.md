# Security Policy

## Scope & Threat Model

Evidence Kit is designed to verify untrusted Git candidate changes against base-pinned policies inside isolated OS sandboxes. Before filing a report, please review [docs/threat-model.md](docs/threat-model.md) for documented trust boundaries and known single-host limitations (such as same-UID host compromise on developer laptops).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as sandbox escapes, symlink traversal bypasses, base-pinning bypasses, JCS/Merkle verification flaws, or secret leakage) in public GitHub issues.

Instead, report them privately using GitHub Security Advisories for this repository (`Security` -> `Report a vulnerability`).

Please include:
- A concise description of the vulnerability and affected crate(s)
- Minimal reproduction steps or a failing test case
- Platform, OS version, and sandbox backend (`nono`, `srt`, `seatbelt`, `apple_container`, `firecracker`)
