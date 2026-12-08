"""Time of deployment against the number of devices N and the wave size k, on the scale lab.

Two models in a clone of the repository in the system container: A is inventory-scale/ as committed, B adds
" rev B" to every description, so each deployment changes every device it is given. For every N (first N FRR
routers), k <= N and repeat: deploy B to them with waves of k, then A again; both are measured.
The journal of each deployment gives t0 (until the credentials are read) and the duration of every wave.

The model T(N, k) = ceil(N / k) * t + t0 is checked as a prediction: t for a wave of k devices is the median
wave duration at the smallest N that has waves of k (fitted there); for larger N it predicts the time.

Writes experiments/results/deploy_runs.csv and deploy_summary.csv.
Usage (root, scale lab running): python experiments/deploy/run.py [--repeats 5] [--n 10 25 50] [--k 1 5 10 25 50]
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
LOGS = ROOT / "lab" / "logs" / "scale"  # /work/logs/scale in the system container
EXP = "/work/logs/scale"
SYSTEM = "clab-agnoknot-scale-agnoknot"
DESCRIPTION = re.compile(r"(description: )([^,}\n]+)")


def model_b(devices_yaml: str) -> str:
    return DESCRIPTION.sub(lambda m: f"{m.group(1)}{m.group(2).rstrip()} rev B", devices_yaml)


def devices(n: int) -> list[str]:
    return [f"frr{i:02d}" for i in range(1, n + 1)]


def plan(sizes: list[int], waves: list[int], repeats: int) -> list[tuple[int, int, int]]:
    return [(n, k, r) for n in sizes for k in waves if k <= n for r in range(1, repeats + 1)]


def predicted(runs: list[dict]) -> list[dict]:
    """Median measured time per (N, k) and T(N, k) with t of the smallest N that has waves of k."""
    t_of, rows = {}, []
    for n, k in sorted({(r["n"], r["k"]) for r in runs}):
        group = [r for r in runs if (r["n"], r["k"]) == (n, k) and r["result"] == "deployed"]
        if not group:
            continue
        t0 = statistics.median(r["t0_s"] for r in group)
        wave = statistics.median(w for r in group for w in r["waves_s"])
        fitted = k not in t_of
        t_of.setdefault(k, wave)
        measured = statistics.median(r["total_s"] for r in group)
        model = math.ceil(n / k) * t_of[k] + t0
        rows.append({"n": n, "k": k, "runs": len(group), "waves": math.ceil(n / k), "t0_s": round(t0, 2),
                     "t_s": round(t_of[k], 2), "wave_median_s": round(wave, 2),
                     "measured_median_s": round(measured, 2),
                     "measured_min_s": round(min(r["total_s"] for r in group), 2),
                     "measured_max_s": round(max(r["total_s"] for r in group), 2),
                     "model_s": round(model, 2), "error_pct": round(100 * (measured - model) / model, 1),
                     "basis": "fitted" if fitted else "predicted"})
    return rows


def run(cmd: list[str], stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if check and result.returncode:
        sys.exit(f"failed ({result.returncode}): {' '.join(cmd[-6:])}\n{result.stderr[-2000:]}")
    return result


def exec_args(workdir: str) -> list[str]:
    return ["docker", "exec", "-i", "-w", workdir, "-e", "AGNOKNOT_APPROLE=/run/approle/engineer",
            "-e", "PYTHONPATH=/work/repo/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", f"AGNOKNOT_JOURNAL={EXP}/journal.jsonl", "-e", f"AGNOKNOT_REPORTS={EXP}/reports", SYSTEM]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--n", type=int, nargs="+", default=[10, 25, 50])
    parser.add_argument("--k", type=int, nargs="+", default=[1, 5, 10, 25, 50])
    args = parser.parse_args(argv)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = LOGS / stamp
    out.mkdir(parents=True, exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    clone = f"/tmp/exp-deploy-{stamp}"
    sh, git = exec_args("/work"), ["git", "-C", clone, "-c", "user.name=experiment", "-c", "user.email=experiment@lab"]
    run(sh + ["git", "clone", "-q", "/work/repo", clone])
    run(sh + git + ["checkout", "-q", "-b", "a"])
    text = run(sh + ["cat", f"{clone}/inventory-scale/devices.yaml"]).stdout
    run(sh + ["sh", "-c", f"cat > {clone}/inventory-scale/devices.yaml"], stdin=model_b(text))
    run(sh + git + ["checkout", "-q", "-b", "b"])
    run(sh + git + ["commit", "-q", "-am", "Model B of the deployment experiment"])
    inside = exec_args(clone)
    journal = LOGS / "journal.jsonl"

    def deploy(branch: str, n: int, k: int, tag: str) -> dict:
        run(inside + git + ["checkout", "-q", branch])
        before = len(journal.read_text().splitlines()) if journal.exists() else 0
        started = time.monotonic()
        result = run(inside + ["python", "-m", "agnoknot.cli", "deploy", "-m", "inventory-scale", "--wave-size",
                               str(k), *[a for d in devices(n) for a in ("-d", d)]], check=False)
        wall = time.monotonic() - started
        (out / f"{tag}.log").write_text(result.stdout + result.stderr)
        records = journal.read_text().splitlines() if journal.exists() else []
        record = json.loads(records[-1]) if len(records) > before else {}
        durations = record.get("durations", {})
        waves = durations.get("waves", [])
        return {"n": n, "k": k, "model": branch.upper(), "exit_code": result.returncode,
                "result": record.get("result"), "t0_s": durations.get("t0", 0.0), "waves_s": waves,
                "total_s": round(durations.get("t0", 0.0) + sum(waves), 2), "wall_s": round(wall, 2),
                "changed": sum(o["status"] == "confirmed" for o in record.get("outcome", {}).values())}

    runs = []
    deploy("a", max(args.n), max(args.n), "restore")
    for n, k, repeat in plan(args.n, args.k, args.repeats):
        for branch in ("b", "a"):
            row = deploy(branch, n, k, f"n{n}-k{k}-{repeat}-{branch}")
            row["repeat"] = repeat
            runs.append(row)
            print(f"N={n} k={k} #{repeat} {branch.upper()}: {row['result']}, {row['total_s']} s "
                  f"({len(row['waves_s'])} waves), confirmed {row['changed']}/{n}")
        with (RESULTS / "deploy_runs.csv").open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["n", "k", "repeat", "model", "exit_code", "result", "t0_s",
                                                   "waves_s", "total_s", "wall_s", "changed"])
            writer.writeheader()
            writer.writerows({**r, "waves_s": " ".join(map(str, r["waves_s"]))} for r in runs)
    summary = predicted(runs)
    with (RESULTS / "deploy_summary.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary[0]) if summary else ["n"])
        writer.writeheader()
        writer.writerows(summary)
    bad = [r for r in runs if r["result"] != "deployed" or r["changed"] != r["n"]]
    print(f"deployments: {len(runs)}, not fully deployed: {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
