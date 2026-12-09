"""Lifetime of Vault tokens from the audit log of Vault: issued, revoked, used after revocation.

A token is followed by the HMACs of its value and of its accessor: the response of an AppRole login carries
them in auth, later records in request.client_token / client_token_accessor and in auth. A token counts as
revoked by a successful auth/token/revoke-self made with it, or by auth/token/revoke (-orphan) or
auth/token/revoke-accessor naming it in the request data. For every token issued since SINCE: role, TTL given,
records made with it, when it was revoked, how long it lived and whether it was still accepted after revocation.
The audit log holds only HMACs of tokens.

Writes experiments/results/security_tokens.csv.
Usage (root: the log is in the Vault storage): python experiments/security/audit.py AUDIT_LOG [--since ISO_TIME]
    [--trace]; --trace prints time, type, path and outcome of every record of each token (no HMACs, no data).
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
FIELDS = ("role", "issued", "ttl_s", "records", "revoked", "lived_s", "within_limit", "accepted_after_revoke",
          "denied_after_revoke")
REVOKE_SELF = "auth/token/revoke-self"
REVOKE_BY_TOKEN = ("auth/token/revoke", "auth/token/revoke-orphan")
REVOKE_BY_ACCESSOR = "auth/token/revoke-accessor"


def moment(text: str) -> datetime:
    """Time of a record; Vault writes nanoseconds, Python reads microseconds."""
    text = re.sub(r"(\.\d{6})\d*", r"\1", text.replace("Z", "+00:00"))
    return datetime.fromisoformat(text)


def _own(entry: dict, by_value: dict, by_accessor: dict) -> dict | None:
    """The token the record was made with, by the HMAC of its value or of its accessor."""
    request, auth = entry.get("request", {}), entry.get("auth") or {}
    for value in (request.get("client_token"), auth.get("client_token")):
        if value in by_value:
            return by_value[value]
    for accessor in (request.get("client_token_accessor"), auth.get("accessor")):
        if accessor in by_accessor:
            return by_accessor[accessor]
    return None


def _revoked(entry: dict, own: dict | None, by_value: dict, by_accessor: dict) -> dict | None:
    """The token a successful revocation record revokes, if it is one."""
    if entry["type"] != "response" or "error" in entry:
        return None
    request = entry.get("request", {})
    path, data = request.get("path", ""), request.get("data") or {}
    if path == REVOKE_SELF:
        return own
    if path in REVOKE_BY_TOKEN:
        return by_value.get(data.get("token"))
    if path == REVOKE_BY_ACCESSOR:
        return by_accessor.get(data.get("accessor"))
    return None


def tokens(lines: list[str], since: datetime | None = None, trace: list | None = None) -> list[dict]:
    """Tokens issued since `since`; with a list as trace, (token number, time, type, path, error) is added to it."""
    issued, by_value, by_accessor = [], {}, {}
    for line in lines:
        if not line.strip():
            continue
        entry = json.loads(line)
        when = moment(entry["time"])
        if since and when < since:
            continue
        path = entry.get("request", {}).get("path", "")
        if entry["type"] == "response" and path == "auth/approle/login" and "error" not in entry:
            auth = entry["response"]["auth"]
            token = {"role": auth.get("metadata", {}).get("role_name", ""), "issued": when,
                     "ttl_s": auth.get("token_ttl", ""), "records": 0, "revoked": None, "accepted": 0, "denied": 0}
            issued.append(token)
            by_value[auth["client_token"]] = token
            if auth.get("accessor"):
                by_accessor[auth["accessor"]] = token
            continue
        own = _own(entry, by_value, by_accessor)
        if own is not None and trace is not None:
            trace.append((issued.index(own) + 1, when.isoformat(timespec="milliseconds"), entry["type"], path,
                          entry.get("error", "")))
        target = _revoked(entry, own, by_value, by_accessor)
        if target is not None and target["revoked"] is None:
            target["revoked"] = when
            if target is own:
                continue
        if own is None or entry["type"] != "response":
            continue
        if own["revoked"] is None:
            own["records"] += 1
        elif "permission denied" in entry.get("error", ""):
            own["denied"] += 1
        else:
            own["accepted"] += 1
    rows = []
    for t in issued:
        lived = (t["revoked"] - t["issued"]).total_seconds() if t["revoked"] else None
        rows.append({"role": t["role"], "issued": t["issued"].isoformat(timespec="seconds"), "ttl_s": t["ttl_s"],
                     "records": t["records"],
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
    parser.add_argument("--trace", action="store_true", help="print the records of every token")
    args = parser.parse_args()
    trace = [] if args.trace else None
    rows = tokens(args.log.read_text().splitlines(), moment(args.since) if args.since else None, trace)
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "security_tokens.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    for r in rows:
        state = f"revoked after {r['lived_s']} s" if r["revoked"] else "not revoked, ends with its TTL"
        print(f"{r['role']:>9} {r['issued']}: TTL {r['ttl_s']} s, records {r['records']}, {state}, "
              f"after revocation accepted {r['accepted_after_revoke']}, denied {r['denied_after_revoke']}")
    for number, when, kind, path, error in trace or []:
        print(f"  token {number} {when} {kind:>8} {path}{'  error: ' + error if error else ''}")
    bad = [r for r in rows if not r["within_limit"] or r["accepted_after_revoke"]]
    return 1 if bad or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
