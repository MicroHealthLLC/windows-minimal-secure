# Security policy

`harden-and-audit.ps1` runs as SYSTEM and modifies security policy, registry
settings, services, Microsoft Defender and Windows Firewall. A flaw in it can
lock an administrator out or weaken a host, so reports are taken seriously.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately through GitHub:
**Security → Report a vulnerability** on this repository (private
vulnerability reporting). Include the Windows edition and build number, the
script version, what you ran, and what happened.

We acknowledge a report within 3 business days and keep you informed until it
is fixed and released.

## Supported versions

Only the newest release on the `main` release line (`releases/latest`)
receives fixes. Always verify downloads against `SHA256SUMS` before running.

## What this repository never contains

- Credentials, keys, tokens, BitLocker recovery keys, or host-specific values.
- Anything that blocks outbound traffic (the firewall's default outbound action
  must remain Allow so the host always reaches Tueri Core).

Security scanning (secrets, workflows, dependencies) is done by Tueri Core,
which scans every MicroHealth repository; CI runs no scanners.
