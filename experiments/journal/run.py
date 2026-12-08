"""Integrity of the operation journal: every record of a copy is tampered with, the chain check must find it.

Kinds of tampering, each applied to every record in turn:
  edit     a field of the record is changed;
  remove   the record is removed;
  swap     the record changes places with the next one;
  rehash   a field is changed and the hash of that record recomputed, as someone who knows the format would do.
The check is agnoknot.cli.journal.verify, the function behind 'agnoknot journal verify'. The journal is a copy
of lab/logs/journal.jsonl (the real one is not touched) or, without it, a synthetic one of 20 records.

Writes experiments/results/journal.csv (one row per trial) and journal_summary.csv (one row per kind).
Usage: python experiments/journal/run.py [--journal PATH]
"""

from __future__ import annotations

import argparse
import copy
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from agnoknot.cli import journal  # noqa: E402

RESULTS = ROOT / "experiments" / "results"
SOURCE = ROOT / "lab" / "logs" / "journal.jsonl"
KINDS = ("edit", "remove", "swap", "rehash")
FIELDS = ("kind", "position", "records", "detected", "reported", "expected", "reason")


def synthetic(n: int = 20) -> list[dict]:
    """Records made by journal.append in memory: the same fields, time and chain as real ones."""
    records = []
    for i in range(n):
        record = {"time": f"2026-12-07T10:{i:02d}:00+00:00", "operation": "deploy", "role": "engineer",
                  "result": "deployed", "commit": f"{i:040x}", "devices": ["core1"],
                  "prev_hash": records[-1]["hash"] if records else journal.GENESIS}
        record["hash"] = journal.digest(record)
        records.append(record)
    return records


def tampered(records: list[dict], kind: str, i: int) -> list[dict]:
    """A copy of the records with record i (0-based) tampered with."""
    out = copy.deepcopy(records)
    if kind in ("edit", "rehash"):
        out[i]["result"] = "edited" if out[i].get("result") != "edited" else "changed"
        if kind == "rehash":
            out[i]["hash"] = journal.digest(out[i])
    elif kind == "remove":
        del out[i]
    elif kind == "swap":
        out[i], out[i + 1] = out[i + 1], out[i]
    else:
        raise ValueError(kind)
    return out


def expected(kind: str, i: int, n: int) -> int | None:
    """Number (1-based) the check should report; None where a hash chain alone cannot see the change:
    the last record removed, or the last record changed with its hash recomputed."""
    last = i == n - 1
    if kind == "rehash":
        return None if last else i + 2
    if kind == "remove":
        return None if last else i + 1
    return i + 1


def trial(records: list[dict], kind: str, i: int) -> dict:
    found = journal.verify(tampered(records, kind, i))
    return {"kind": kind, "position": i + 1, "records": len(records), "detected": found is not None,
            "reported": found[0] if found else "", "expected": expected(kind, i, len(records)) or "",
            "reason": found[1] if found else ""}


def summary(rows: list[dict]) -> list[dict]:
    out = []
    for kind in KINDS:
        part = [r for r in rows if r["kind"] == kind]
        out.append({"kind": kind, "trials": len(part), "detected": sum(r["detected"] for r in part),
                    "right_number": sum(r["detected"] and r["reported"] == r["expected"] for r in part),
                    "missed_positions": " ".join(str(r["position"]) for r in part if not r["detected"])})
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--journal", type=Path, default=SOURCE)
    args = parser.parse_args()
    if args.journal.exists():
        records, source = journal.read(args.journal), str(args.journal.relative_to(ROOT))
    else:
        records, source = synthetic(), "synthetic"
    if journal.verify(records) is not None:
        print(f"{source} is broken already: {journal.verify(records)}", file=sys.stderr)
        return 1

    rows = [trial(records, kind, i) for kind in KINDS
            for i in range(len(records) - (1 if kind == "swap" else 0))]
    # Every result must agree with what the hash chain can see: detected where expected, at that number.
    wrong = [r for r in rows if r["detected"] != bool(r["expected"]) or r["reported"] != r["expected"]]

    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "journal.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    totals = summary(rows)
    with (RESULTS / "journal_summary.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("source", *totals[0]))
        writer.writeheader()
        writer.writerows({"source": source, **t} for t in totals)
    print(f"{source}: {len(records)} records")
    for t in totals:
        missed = f", missed at {t['missed_positions']}" if t["missed_positions"] else ""
        print(f"{t['kind']:>7}: detected {t['detected']}/{t['trials']}, right number {t['right_number']}{missed}")
    example = next(r for r in rows if r["kind"] == "edit" and r["position"] == 2)
    print(f"example: Journal is broken at record {example['reported']} of {example['records']}: {example['reason']}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
