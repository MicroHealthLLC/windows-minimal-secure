#!/usr/bin/env python3
"""Validate checks.json invariants (rule 18: never block outbound traffic)."""
import json
import sys
from pathlib import Path

def main() -> int:
    os_name = sys.argv[1]
    data = json.loads(Path("checks.json").read_text(encoding="utf-8"))
    checks = data.get("checks")
    if not isinstance(checks, list) or not checks:
        print("::error::checks.json must have a non-empty checks list")
        return 1
    seen = set()
    errors = []
    for i, c in enumerate(checks):
        cid = c.get("id")
        if not cid or not isinstance(cid, str):
            errors.append(f"check[{i}]: missing id")
        elif cid in seen:
            errors.append(f"duplicate check id: {cid}")
        seen.add(cid)
        k = c.get("check") or {}
        if os_name == "windows":
            if c.get("roles") not in ("workstation", "server", "both"):
                errors.append(f"{cid}: invalid roles {c.get('roles')!r}")
            if k.get("type") == "registry" and k.get("name") == "DefaultOutboundAction":
                val = k.get("set", k.get("value"))
                if val is not None and int(val) != 0:
                    errors.append(f"{cid}: DefaultOutboundAction must be 0 (allow), got {val!r}")
            if k.get("type") == "service" and str(k.get("service", "")).lower().startswith("tuericore"):
                errors.append(f"{cid}: must never touch a TueriCore service")
        elif os_name == "macos":
            if k.get("type") == "command" and "com.microhealth" in str(k.get("command", "")):
                errors.append(f"{cid}: must never touch com.microhealth.* launchd jobs")
    if errors:
        for e in errors:
            print(f"::error::{e}")
        return 1
    print(f"OK: {len(checks)} {os_name} checks validated")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
