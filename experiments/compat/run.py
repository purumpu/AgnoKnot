"""Which operations worked on which platform, from the journals of the lab: platform -> Dry-Run / deploy / audit.

Sources: lab/logs/journal.jsonl (lab-deploy, test-lab, lab-drift) and lab/logs/faults/journal.jsonl (exp-faults),
with the drift reports their records name. Per device of every operation:
  Dry-Run: planned or unchanged without errors;
  deployment: confirmed or unchanged; a rolled back device counts apart (exp-faults rolls devices back on
  purpose), failed, unreachable or needing intervention is a failure;
  audit: the device was read and compared (no error in the report).
Platforms are the groups of lab/agnoknot.clab.yml. Writes experiments/results/compat.csv.
Usage: python experiments/compat/run.py [--since 2026-12-08]
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
SOURCES = [ROOT / "lab" / "logs", ROOT / "lab" / "logs" / "faults"]  # journal.jsonl and reports/ in each
PLATFORMS = {"iol-l3": "Cisco IOS XE (IOL L3)", "iol-l2": "Cisco IOS XE (IOL L2)", "chr": "MikroTik RouterOS 7 (CHR)",
             "frr": "Linux + FRR"}
FIELDS = ("platform", "devices", "dry_run_ok", "dry_run_total", "deploy_ok", "deploy_rolled_back", "deploy_failed",
          "audit_ok", "audit_total")


def platforms() -> dict[str, str]:
    """Device -> platform, from the groups of the working lab."""
    nodes = yaml.safe_load((ROOT / "lab" / "agnoknot.clab.yml").read_text())["topology"]["nodes"]
    return {name: PLATFORMS[node["group"]] for name, node in nodes.items() if node.get("group") in PLATFORMS}


def tally(records: list[dict], reports: dict[str, dict], platform_of: dict[str, str]) -> list[dict]:
    rows = {p: {"platform": p, "devices": 0, **{f: 0 for f in FIELDS[2:]}} for p in PLATFORMS.values()}
    for name, p in platform_of.items():
        rows[p]["devices"] += 1
    for record in records:
        operation = record.get("operation")
        if operation in ("dry-run", "deploy"):
            for name, outcome in record.get("outcome", {}).items():
                row, status, errors = rows[platform_of[name]], outcome["status"], outcome.get("errors")
                if operation == "dry-run":
                    row["dry_run_total"] += 1
                    row["dry_run_ok"] += status in ("planned", "unchanged") and not errors
                elif status in ("confirmed", "unchanged"):
                    row["deploy_ok"] += 1
                elif status == "rolled_back":
                    row["deploy_rolled_back"] += 1
                elif status != "not_started":
                    row["deploy_failed"] += 1
        elif operation == "drift" and record.get("report") in reports:
            for device in reports[record["report"]]["devices"]:
                row = rows[platform_of[device["device"]]]
                row["audit_total"] += 1
                row["audit_ok"] += not device["error"]
    return [r for r in rows.values() if r["devices"]]


def read(since: str | None) -> tuple[list[dict], dict[str, dict]]:
    records, reports = [], {}
    for folder in SOURCES:
        journal = folder / "journal.jsonl"
        if journal.exists():
            records += [r for r in map(json.loads, journal.read_text().splitlines())
                        if not since or r.get("time", "") >= since]
        for path in sorted((folder / "reports").glob("*.json")) if (folder / "reports").is_dir() else []:
            reports[path.stem] = json.loads(path.read_text())
    return records, reports


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--since", help="ISO date or time; earlier records are left out")
    args = parser.parse_args(argv)
    records, reports = read(args.since)
    rows = tally(records, reports, platforms())
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "compat.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(records)} records, {len(reports)} reports")
    for r in rows:
        print(f"{r['platform']}: dry-run {r['dry_run_ok']}/{r['dry_run_total']}, deploy ok {r['deploy_ok']}, "
              f"rolled back {r['deploy_rolled_back']}, failed {r['deploy_failed']}, audit {r['audit_ok']}/{r['audit_total']}")
    complete = all(r["dry_run_total"] and r["deploy_ok"] and r["audit_total"] for r in rows)
    return 0 if complete and not any(r["deploy_failed"] or r["audit_ok"] < r["audit_total"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
