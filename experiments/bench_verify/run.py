"""Time of the full pre-flight check on synthetic topologies of growing size.

Usage: python experiments/bench_verify/run.py [--repeats 30] [--sizes 50,100,...]
"""

from __future__ import annotations

import argparse
import csv
import statistics
import time
from pathlib import Path

from topology import change, generate

from agnoknot.model import parse_model
from agnoknot.verify import Delta, preflight
from agnoknot.verify.graphs import D

SIZES = (50, 100, 250, 500, 750, 1000)
RESULTS = Path(__file__).resolve().parents[1] / "results" / "bench_verify.csv"
FIELDS = ("n", "links", "vlans", "prefixes", "static_routes", "repeats", "mean_s", "std_s", "min_s", "max_s")


def measure(n: int, repeats: int) -> dict:
    data = generate(n)
    model = parse_model(data)
    delta = Delta.from_dict(change(data))
    report = preflight(model, delta)
    if not report.valid:
        raise RuntimeError(f"n = {n}: synthetic change was rejected\n{report.to_text()}")

    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        preflight(model, delta)
        times.append(time.perf_counter() - start)
    return {
        "n": n,
        "links": len(model.links),
        "vlans": len(model.vlans),
        "prefixes": len(D(model)),
        "static_routes": len(model.static_routes),
        "repeats": repeats,
        "mean_s": f"{statistics.mean(times):.4f}",
        "std_s": f"{statistics.stdev(times):.4f}",
        "min_s": f"{min(times):.4f}",
        "max_s": f"{max(times):.4f}",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=30)
    parser.add_argument("--sizes", default=",".join(map(str, SIZES)))
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for n in map(int, args.sizes.split(",")):
            row = measure(n, args.repeats)
            writer.writerow(row)
            f.flush()
            print(f"n={n:5d}  mean={row['mean_s']} s  std={row['std_s']} s", flush=True)


if __name__ == "__main__":
    main()
