# Windows security guide

Tueri Core's security guide for Windows 11 (build 22000 and later) and Windows
Server 2019 (build 17763), 2022 (build 20348) and 2025 (build 26100) member
servers. Fleet's **Harden** runs it on a host as SYSTEM, restarts the host and
runs the benchmark again.

| File | What it is |
|---|---|
| `harden-and-audit.ps1` | The guide. It applies what `checks.json` sets and prints one line per check. |
| `checks.json` | Tueri Core's CIS-aligned check set for Windows, aligned with the CIS Microsoft Windows 11 Enterprise Benchmark Level 1 and the CIS Microsoft Windows Server 2019 / 2022 / 2025 Benchmark Level 1 (Member Server). It is not the CIS benchmark itself and is not certified by CIS. The agent's benchmark reads its own copy of this file. |
| `local.json` | Your changes: `skip` lists check ids the guide leaves alone, and `set` gives a check another value (for example your own logon banner). |

Change the guide here, in Code, like any repository. Hosts run the commit
merged on `main`, and each hardening records the commit it ran. Prefer
`local.json` over editing `checks.json`: the benchmark keeps measuring the
shipped values, so a value changed in `checks.json` reads as failed.

The guide never blocks outbound traffic (the firewall's default outbound action
stays Allow, so the host always reaches Tueri Core). It never changes a Tueri
Core service, never turns on BitLocker and never changes Remote Desktop's on/off
switch. A host joined to a domain takes its domain's Group Policy over these
local settings wherever the two disagree.
