"""Criticality of drift: one manual change at a time on the working lab, audited by the system.

Runs in the system container (VAULT_ADDR, VAULT_CACERT, AppRole of the engineer):
  python /work/repo/experiments/drift/run.py > experiments/results/drift.csv
For every change: make it on the device outside the system (one session as the automation account), run
'agnoknot drift' for that device, undo the change, run drift again to see the device back in sync.
The level the system gives is compared with the level the requirement sets for the kind of change:
critical for accounts, access keys, management settings and an unused port brought up; significant for
addressing, routes, VLAN, STP and interface state; minor for descriptions.

ACL and SNMP are left out: the requirement names no level for them. classify.py puts snmp-server and
/snmp among the management services (critical); an ACL matches no rule and is significant.
An unused port is tried on IOS only: CHR and FRR in the lab have only the ports of their links.
A change the device itself refuses (an error line in its answer) is 'not_applied': it is kept in the results
with the message of the device, but left out of the share of changes the system classified as required.
The operations go to their own journal and reports in /work/logs/drift-exp. Nothing secret is printed.
"""

from __future__ import annotations

import csv
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass

CRITICAL, SIGNIFICANT, MINOR = "critical", "significant", "minor"
EXPECTED = {"accounts": CRITICAL, "access keys": CRITICAL, "management": CRITICAL, "unused port": CRITICAL,
            "addressing": SIGNIFICANT, "routes": SIGNIFICANT, "vlan": SIGNIFICANT, "stp": SIGNIFICANT,
            "interface state": SIGNIFICANT, "description": MINOR}
EXP = "/work/logs/drift-exp"
FIELDS = ("change", "device", "platform", "kind", "expected", "found", "result", "ok", "plus", "minus", "delta",
          "device_message", "undo_errors", "audit_s", "restored", "lines")
RESULTS = ("match", "mismatch", "not_applied")


@dataclass(frozen=True)
class Change:
    name: str
    device: str
    kind: str
    apply: tuple[str, ...]
    undo: tuple[str, ...]


def key_hash() -> str:
    """A random value in the form of an IOS key-hash: it stands for a key nobody holds."""
    return secrets.token_hex(32).upper()


def changes() -> list[Change]:
    return [
        Change("core1 account", "core1", "accounts", ("username drift-test privilege 1 nopassword",),
               ("no username drift-test",)),
        Change("core1 key", "core1", "access keys",
               ("ip ssh pubkey-chain", " username drift-test", f"  key-hash ssh-rsa {key_hash()}"),
               ("ip ssh pubkey-chain", " no username drift-test")),
        Change("core1 SSH timeout", "core1", "management", ("ip ssh time-out 30",), ("ip ssh time-out 60",)),
        Change("core1 unused port up", "core1", "unused port", ("interface Ethernet0/3", " no shutdown"),
               ("interface Ethernet0/3", " shutdown")),
        Change("core1 secondary address", "core1", "addressing",
               ("interface Ethernet0/2", " ip address 10.0.11.1 255.255.255.0 secondary"),
               ("interface Ethernet0/2", " no ip address 10.0.11.1 255.255.255.0 secondary")),
        Change("core1 static route", "core1", "routes", ("ip route 10.99.0.0 255.255.0.0 10.0.0.2",),
               ("no ip route 10.99.0.0 255.255.0.0 10.0.0.2",)),
        Change("core1 description", "core1", "description", ("interface Ethernet0/1", " description core2 link"),
               ("interface Ethernet0/1", " description core2")),
        Change("sw1 VLAN", "sw1", "vlan", ("vlan 99", " name drift-test"), ("no vlan 99",)),
        Change("sw1 STP priority", "sw1", "stp", ("spanning-tree mst 0 priority 0",),
               ("spanning-tree mst 0 priority 4096",)),
        Change("sw1 port down", "sw1", "interface state", ("interface Ethernet0/3", " shutdown"),
               ("interface Ethernet0/3", " no shutdown")),
        Change("sw1 unused port up", "sw1", "unused port", ("interface Ethernet1/1", " no shutdown"),
               ("interface Ethernet1/1", " shutdown")),
        Change("dist1 account", "dist1", "accounts", ("/user add name=drift-test group=read",),
               ("/user remove [find name=drift-test]",)),
        Change("dist1 www port", "dist1", "management", ("/ip service set www port=8080",),
               ("/ip service set www port=80",)),
        Change("dist1 address", "dist1", "addressing", ("/ip address add address=10.0.21.2/24 interface=vlan20",),
               ('/ip address remove [find address="10.0.21.2/24"]',)),
        Change("dist1 static route", "dist1", "routes", ("/ip route add dst-address=10.99.0.0/16 gateway=10.0.20.1",),
               ("/ip route remove [find dst-address=10.99.0.0/16]",)),
        Change("dist1 VLAN", "dist1", "vlan", ("/interface bridge vlan add bridge=bridge1 vlan-ids=99 tagged=ether2",),
               ("/interface bridge vlan remove [find vlan-ids=99]",)),
        Change("dist1 STP priority", "dist1", "stp", ("/interface bridge set [find name=bridge1] priority=0x7000",),
               ("/interface bridge set [find name=bridge1] priority=0x8000",)),
        Change("dist1 port down", "dist1", "interface state",
               ("/interface ethernet set [find default-name=ether3] disabled=yes",),
               ("/interface ethernet set [find default-name=ether3] disabled=no",)),
        Change("dist1 comment", "dist1", "description",
               ("/interface ethernet set [find default-name=ether2] comment=sw1-link",),
               ("/interface ethernet set [find default-name=ether2] comment=sw1",)),
        Change("srv1 vty timeout", "srv1", "management", ("line vty", " exec-timeout 5 0"),
               ("line vty", " exec-timeout 10 0")),  # the default of FRR; 'no exec-timeout' leaves 'exec-timeout 0 0'
        Change("srv1 address", "srv1", "addressing", ("interface eth1", " ip address 10.0.11.10/24"),
               ("interface eth1", " no ip address 10.0.11.10/24")),
        Change("srv1 static route", "srv1", "routes", ("ip route 10.99.0.0/16 10.0.10.1",),
               ("no ip route 10.99.0.0/16 10.0.10.1",)),
        Change("srv1 port down", "srv1", "interface state", ("interface eth1", " shutdown"),
               ("interface eth1", " no shutdown")),
        Change("srv1 description", "srv1", "description", ("interface eth1", " description dist1 link"),
               ("interface eth1", " no description")),
    ]


def send(conn, platform: str, lines: tuple[str, ...]) -> str:
    """Configuration lines as a person would type them; IOS asks to confirm 'no username'."""
    from agnoknot.deploy import revert

    if platform == "routeros":
        return "".join(conn.send_command(line, cmd_verify=False) for line in lines)
    if platform == "linux":
        return conn.send_command(revert._vtysh(list(lines)))
    conn.config_mode()
    out = ""
    for line in lines:
        out += conn.send_command_timing(line)
        if "[confirm]" in out[-200:]:
            out += conn.send_command_timing("")
    conn.exit_config_mode()
    return out


def on_device(model, name: str, lines: tuple[str, ...]) -> list[str]:
    """Send lines in one session with credentials read for it; error lines of the device."""
    from agnoknot.deploy import collect, revert
    from agnoknot.secrets import login, read_credentials, revoke

    client = login(os.environ["VAULT_ADDR"], os.environ.get("AGNOKNOT_APPROLE", "/run/approle/engineer"))
    try:
        creds = read_credentials(client)
    finally:
        revoke(client)
    dev = model.devices[name]
    with collect.connect(dev, creds) as conn:
        return revert._errors(dev.platform, send(conn, dev.platform, lines))


def audit(name: str) -> tuple[dict, float]:
    """The device as the drift report of the system shows it, and how long the audit took."""
    env = {**os.environ, "AGNOKNOT_JOURNAL": f"{EXP}/journal.jsonl", "AGNOKNOT_REPORTS": f"{EXP}/reports"}
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-m", "agnoknot.cli", "drift", "-m", "/work/repo/inventory",
                             "-d", name, "--json"], capture_output=True, text=True, env=env, cwd="/work/repo")
    elapsed = round(time.monotonic() - started, 2)
    try:
        return json.loads(result.stdout)["devices"][0], elapsed
    except (json.JSONDecodeError, KeyError, IndexError):
        return {"error": f"drift exited with {result.returncode}", "findings": []}, elapsed


def judge(change: Change, platform: str, device: dict, errors: list[str], undo_errors: list[str], elapsed: float,
          after: dict) -> dict:
    """match or mismatch of the level the system gave; not_applied when the device refused the change."""
    findings = device.get("findings", [])
    found = device.get("level") if not device.get("error") else "not audited"
    expected = EXPECTED[change.kind]
    result = "not_applied" if errors else "match" if found == expected else "mismatch"
    return {"change": change.name, "device": change.device, "platform": platform, "kind": change.kind,
            "expected": expected, "found": found, "result": result, "ok": result == "match",
            "plus": sum(f["side"] == "+" for f in findings), "minus": sum(f["side"] == "-" for f in findings),
            "delta": device.get("delta"), "device_message": "; ".join(errors), "undo_errors": "; ".join(undo_errors),
            "audit_s": elapsed,
            "restored": not after.get("error") and not after.get("findings"),
            "lines": " | ".join(f"{f['side']} {f['level']}: {f['line']}" for f in findings)}


def main(argv: list[str]) -> int:
    from agnoknot.model import load_model

    model = load_model("/work/repo/inventory")
    selected = [c for c in changes() if not argv or c.device in argv or c.name in argv]
    rows = []
    for device in sorted({c.device for c in selected}):
        before, _ = audit(device)
        if before.get("error") or before.get("findings"):
            print(f"{device}: not in sync before the experiment; run lab-deploy first", file=sys.stderr)
            return 1
    for change in selected:
        platform = model.devices[change.device].platform
        errors = on_device(model, change.device, change.apply)
        found, elapsed = audit(change.device)
        undo_errors = on_device(model, change.device, change.undo)
        after, _ = audit(change.device)
        row = judge(change, platform, found, errors, undo_errors, elapsed, after)
        rows.append(row)
        print(f"{change.name}: {row['result']}, expected {row['expected']}, found {row['found']}, "
              f"restored {row['restored']}" + (f"; device: {row['device_message']}" if errors else ""), file=sys.stderr)
        if not row["restored"]:
            print(f"{change.device} is not back in sync: stopped; run lab-deploy", file=sys.stderr)
            break
    writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)
    counts = summary(rows)
    print(f"applied {counts['applied']}: match {counts['match']}, mismatch {counts['mismatch']}; "
          f"not applied by the device {counts['not_applied']}", file=sys.stderr)
    applied = [r for r in rows if r["result"] != "not_applied"]
    return 0 if applied and all(r["ok"] for r in applied) and all(r["restored"] for r in rows) else 1


def summary(rows: list[dict]) -> dict[str, int]:
    counts = {k: sum(r["result"] == k for r in rows) for k in RESULTS}
    return {**counts, "applied": counts["match"] + counts["mismatch"]}


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
