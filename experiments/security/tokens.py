"""Tokens of Vault for every role: lifetime, access to the device credentials, use after revocation.

Runs in the system container (VAULT_ADDR, VAULT_CACERT, AppRole IDs in /run/approle/<role>):
  python /work/repo/experiments/security/tokens.py [--ttl-wait]
For each role: log in, read the TTL the token got, try to read the device credentials, revoke the token,
try to use it again. With --ttl-wait one more token is left unrevoked until its TTL is over and is used then.
Prints CSV rows; no token or secret is printed.
"""

from __future__ import annotations

import csv
import os
import sys
import time

import hvac

from agnoknot.secrets import VaultUnavailable, login, read_credentials, revoke

ROLES = ("engineer", "scheduler", "auditor")
LIMIT_S = 900  # requirement: a token lives at most 15 minutes
READS_CREDENTIALS = {"engineer": True, "scheduler": True, "auditor": False}
FIELDS = ("role", "check", "expected", "observed", "ok")


def used_after(client) -> str:
    """'denied' if Vault refuses the token now, 'accepted' otherwise."""
    try:
        client.auth.token.lookup_self()
        return "accepted"
    except hvac.exceptions.Forbidden:
        return "denied"


def check_role(addr: str, folder: str, role: str) -> list[dict]:
    rows = []

    def row(check, expected, observed, ok=None):
        rows.append({"role": role, "check": check, "expected": expected, "observed": observed,
                     "ok": str(expected) == str(observed) if ok is None else ok})

    client = login(addr, f"{folder}/{role}")
    ttl = client.auth.token.lookup_self()["data"]["creation_ttl"]
    row("token TTL at login, s", f"<= {LIMIT_S}", ttl, ttl <= LIMIT_S)
    try:
        read_credentials(client)
        reads = True
    except VaultUnavailable:
        reads = False
    row("reads device credentials", READS_CREDENTIALS[role], reads)
    revoke(client)
    row("token used after revocation", "denied", used_after(client))
    return rows


def ttl_expiry(addr: str, folder: str) -> list[dict]:
    """A scheduler token never revoked: still accepted before its TTL, denied after it."""
    client = login(addr, f"{folder}/scheduler")
    ttl = client.auth.token.lookup_self()["data"]["ttl"]
    before = used_after(client)
    time.sleep(ttl + 30)
    after = used_after(client)
    return [{"role": "scheduler", "check": "unrevoked token before its TTL", "expected": "accepted",
             "observed": before, "ok": before == "accepted"},
            {"role": "scheduler", "check": f"unrevoked token {ttl + 30} s after login", "expected": "denied",
             "observed": after, "ok": after == "denied"}]


def main(argv: list[str]) -> int:
    addr = os.environ.get("VAULT_ADDR", "https://10.255.0.5:8200")
    folder = os.environ.get("AGNOKNOT_APPROLE_DIR", "/run/approle")
    rows = [r for role in ROLES for r in check_role(addr, folder, role)]
    if "--ttl-wait" in argv:
        rows += ttl_expiry(addr, folder)
    writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)
    return 0 if all(r["ok"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
