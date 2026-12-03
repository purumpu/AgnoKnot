"""Time of the pre-flight check on synthetic topologies of growing size.

Two modes: incremental (C3 only for prefixes touched by the change) and full (every prefix).
Two series: growing (VLANs and prefixes grow with n) and fixed (15 pods: 30 VLANs, 31 prefixes).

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
from agnoknot.verify import Delta, apply_delta, preflight
from agnoknot.verify.graphs import D, D_delta

SIZES = (50, 100, 250, 500, 750, 1000)
SERIES = {"growing": None, "fixed": 15}
MODES = {"incremental": False, "full": True}
RESULTS = Path(__file__).resolve().parents[1] / "results" / "bench_verify.csv"
FIELDS = ("series", "mode", "n", "links", "vlans", "prefixes", "checked_prefixes", "static_routes", "repeats",
          "mean_s", "std_s", "min_s", "max_s")


def measure(series: str, mode: str, n: int, repeats: int) -> dict:
    data = generate(n, SERIES[series])
    model = parse_model(data)
    delta = Delta.from_dict(change(data))
    full = MODES[mode]
    report = preflight(model, delta, full=full)
    if not report.valid:
        raise RuntimeError(f"n = {n}: synthetic change was rejected\n{report.to_text()}")
    target = parse_model(apply_delta(data, delta))

    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        preflight(model, delta, full=full)
        times.append(time.perf_counter() - start)
    return {
        "series": series,
        "mode": mode,
        "n": n,
        "links": len(model.links),
        "vlans": len(model.vlans),
        "prefixes": len(D(model)),
        "checked_prefixes": len(D(target) if full else D_delta(model, target)),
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
        for series in SERIES:
            for mode in MODES:
                for n in map(int, args.sizes.split(",")):
                    row = measure(series, mode, n, args.repeats)
                    writer.writerow(row)
                    f.flush()
                    print(f"{series:8s} {mode:11s} n={n:5d}  mean={row['mean_s']} s  std={row['std_s']} s",
                          flush=True)


if __name__ == "__main__":
    main()
