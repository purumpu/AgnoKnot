"""Lifetime of Vault tokens from the audit log of Vault: issued, revoked, used after revocation.

A token is followed by its HMAC: the response of an AppRole login carries it in auth.client_token, later
requests in request.client_token. For every token issued since SINCE: role, TTL given, when it was revoked,
how long it lived and whether it was still accepted after revocation. The audit log holds only HMACs of tokens.

Writes experiments/results/security_tokens.csv.
Usage (root: the log is in the Vault storage): python experiments/security/audit.py AUDIT_LOG [--since ISO_TIME]
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
LIMIT_S = 900
FIELDS = ("role", "issued", "ttl_s", "revoked", "lived_s", "within_limit", "accepted_after_revoke",
          "denied_after_revoke")


def moment(text: str) -> datetime:
    """Time of a record; Vault writes nanoseconds, Python reads microseconds."""
    text = re.sub(r"(\.\d{6})\d*", r"\1", text.replace("Z", "+00:00"))
    return datetime.fromisoformat(text)


def tokens(lines: list[str], since: datetime | None = None) -> list[dict]:
    issued: dict[str, dict] = {}
    for line in lines:
        if not line.strip():
            continue
        entry = json.loads(line)
        when = moment(entry["time"])
        if since and when < since:
            continue
        request = entry.get("request", {})
        path = request.get("path", "")
        if entry["type"] == "response" and path == "auth/approle/login" and "error" not in entry:
            auth = entry["response"]["auth"]
            issued[auth["client_token"]] = {
                "role": auth.get("metadata", {}).get("role_name", ""), "issued": when,
                "ttl_s": auth.get("token_ttl", ""), "revoked": None, "accepted": 0, "denied": 0}
            continue
        token = issued.get(request.get("client_token", ""))
        if token is None or entry["type"] != "response":
            continue
        if token["revoked"] is None:
            if path == "auth/token/revoke-self" and "error" not in entry:
                token["revoked"] = when
        elif "permission denied" in entry.get("error", ""):
            token["denied"] += 1
        else:
            token["accepted"] += 1
    rows = []
    for t in issued.values():
        lived = (t["revoked"] - t["issued"]).total_seconds() if t["revoked"] else None
        rows.append({"role": t["role"], "issued": t["issued"].isoformat(timespec="seconds"), "ttl_s": t["ttl_s"],
                     "revoked": t["revoked"].isoformat(timespec="seconds") if t["revoked"] else "",
                     "lived_s": f"{lived:.2f}" if lived is not None else "",
                     "within_limit": (lived is not None and lived <= LIMIT_S) or (
                         lived is None and t["ttl_s"] != "" and int(t["ttl_s"]) <= LIMIT_S),
                     "accepted_after_revoke": t["accepted"], "denied_after_revoke": t["denied"]})
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--since", help="ISO time; earlier records are ignored")
    args = parser.parse_args()
    rows = tokens(args.log.read_text().splitlines(), moment(args.since) if args.since else None)
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "security_tokens.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    for r in rows:
        state = f"revoked after {r['lived_s']} s" if r["revoked"] else "not revoked, ends with its TTL"
        print(f"{r['role']:>9} {r['issued']}: TTL {r['ttl_s']} s, {state}, "
              f"after revocation accepted {r['accepted_after_revoke']}, denied {r['denied_after_revoke']}")
    bad = [r for r in rows if not r["within_limit"] or r["accepted_after_revoke"]]
    return 1 if bad or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
