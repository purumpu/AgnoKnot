"""Time of deployment against the number of devices N and the wave size k, on the scale lab.

Two models in a clone of the repository in the system container: A is inventory-scale/ as committed, B adds
" rev B" to every description, so each deployment changes every device it is given. For every N (first N FRR
routers), k <= N and repeat: deploy B to them with waves of k, then A again; both are measured.
The journal of each deployment gives t0 (until the credentials are read) and the duration of every wave;
the load, the mean CPU frequency and the power supply of the host are noted before and after it.

Runs of one sitting form a session (--session); they are added to deploy_runs.csv, never replace it.
The model T(N, k) = t0 + sum of t(m) over the waves, t(m) = c + s * m for a wave of m devices, is checked as
a prediction: t0, c and s come from the smallest N of the session (fitted there), larger N are predicted.

Writes experiments/results/deploy_runs.csv and deploy_summary.csv.
Usage (root, scale lab running): python experiments/deploy/run.py --session NAME [--repeats 5] [--n 10 25 50]
    [--k 1 5 10 25 50]; with --summary only deploy_summary.csv is computed again from deploy_runs.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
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
HOST = ["load", "mhz", "power"]
FIELDS = ["session", "state", "n", "k", "repeat", "model", "exit_code", "result", "t0_s", "waves_s", "total_s",
          "wall_s", "changed", *[f"{h}_{w}" for h in HOST for w in ("before", "after")]]


def model_b(devices_yaml: str) -> str:
    return DESCRIPTION.sub(lambda m: f"{m.group(1)}{m.group(2).rstrip()} rev B", devices_yaml)


def devices(n: int) -> list[str]:
    return [f"frr{i:02d}" for i in range(1, n + 1)]


def plan(sizes: list[int], waves: list[int], repeats: int) -> list[tuple[int, int, int]]:
    return [(n, k, r) for n in sizes for k in waves if k <= n for r in range(1, repeats + 1)]


def wave_sizes(n: int, k: int) -> list[int]:
    """Devices in each wave: full waves of k, the last one holds the rest."""
    return [k] * (n // k) + ([n % k] if n % k else [])


def first_session_state(t0: float) -> str:
    """State of the host in session 1, told by t0 (about 0.59 s in I, 0.89 s in II, 0.30 s in III)."""
    return "III" if t0 < 0.45 else "I" if t0 < 0.75 else "II"


def host_state(proc: Path = Path("/proc"), supplies: Path = Path("/sys/class/power_supply")) -> dict:
    """1-minute load, mean CPU frequency in MHz and power supply (ac, battery, or empty if unknown)."""
    load = float((proc / "loadavg").read_text().split()[0])
    mhz = [float(line.split(":")[1]) for line in (proc / "cpuinfo").read_text().splitlines()
           if line.startswith("cpu MHz")]
    online = []
    for supply in sorted(supplies.glob("*")):
        try:
            if (supply / "type").read_text().strip() == "Mains":
                online.append((supply / "online").read_text().strip() == "1")
        except OSError:
            continue
    power = ("ac" if any(online) else "battery") if online else ""
    return {"load": load, "mhz": round(statistics.mean(mhz)) if mhz else "", "power": power}


def load_runs(path: Path) -> list[dict]:
    """Runs of deploy_runs.csv; rows written before sessions existed belong to session 1."""
    if not path.exists():
        return []
    with path.open() as f:
        rows = list(csv.DictReader(f))
    runs = []
    for row in rows:
        run = {f: row.get(f, "") for f in FIELDS}
        run.update(n=int(row["n"]), k=int(row["k"]), repeat=int(row["repeat"]), t0_s=float(row["t0_s"]),
                   waves_s=[float(w) for w in row["waves_s"].split()], total_s=float(row["total_s"]))
        if not row.get("session"):
            run.update(session="1", state=first_session_state(run["t0_s"]))
        runs.append(run)
    return runs


def write_runs(path: Path, runs: list[dict]) -> None:
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows({**{f: r.get(f, "") for f in FIELDS}, "waves_s": " ".join(map(str, r["waves_s"]))}
                         for r in runs)


def predicted(runs: list[dict]) -> list[dict]:
    """Median measured time per session, state, N and k against T(N, k) fitted on the smallest N of the session."""
    rows = []
    for session in dict.fromkeys(r["session"] for r in runs):
        own = [r for r in runs if r["session"] == session and r["result"] == "deployed"]
        if not own:
            continue
        smallest = min(r["n"] for r in own)
        base = [r for r in own if r["n"] == smallest]
        sizes = [m for r in base for m in wave_sizes(r["n"], r["k"])]
        if len(set(sizes)) < 2:
            print(f"session {session}: N={smallest} has waves of one size only, no model", file=sys.stderr)
            continue
        fit = statistics.linear_regression(sizes, [w for r in base for w in r["waves_s"]])
        c, s = fit.intercept, fit.slope
        t0 = statistics.median(r["t0_s"] for r in base)
        for state, n, k in sorted({(r["state"], r["n"], r["k"]) for r in own}, key=lambda g: (g[1], g[2], g[0])):
            group = [r for r in own if (r["state"], r["n"], r["k"]) == (state, n, k)]
            measured = statistics.median(r["total_s"] for r in group)
            model = t0 + sum(c + s * m for m in wave_sizes(n, k))
            rows.append({"session": session, "state": state, "n": n, "k": k, "runs": len(group),
                         "waves": len(wave_sizes(n, k)),
                         "t0_s": round(statistics.median(r["t0_s"] for r in group), 2),
                         "c": round(c, 3), "s": round(s, 4), "measured_median_s": round(measured, 2),
                         "measured_min_s": round(min(r["total_s"] for r in group), 2),
                         "measured_max_s": round(max(r["total_s"] for r in group), 2),
                         "model_s": round(model, 2), "error_pct": round(100 * (measured - model) / model, 1),
                         "basis": "fitted" if n == smallest else "predicted"})
    return rows


def write_summary(runs: list[dict]) -> None:
    summary = predicted(runs)
    with (RESULTS / "deploy_summary.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary[0]) if summary else ["session"])
        writer.writeheader()
        writer.writerows(summary)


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
    parser.add_argument("--session", help="name of this sitting; default: the start time")
    parser.add_argument("--summary", action="store_true", help="only compute deploy_summary.csv again")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--n", type=int, nargs="+", default=[10, 25, 50])
    parser.add_argument("--k", type=int, nargs="+", default=[1, 5, 10, 25, 50])
    args = parser.parse_args(argv)
    RESULTS.mkdir(parents=True, exist_ok=True)
    runs_csv = RESULTS / "deploy_runs.csv"
    earlier = load_runs(runs_csv)
    if args.summary:
        write_runs(runs_csv, earlier)
        write_summary(earlier)
        return 0
    stamp = time.strftime("%Y%m%d-%H%M%S")
    session = args.session or stamp
    out = LOGS / stamp
    out.mkdir(parents=True, exist_ok=True)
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
        host = host_state()
        started = time.monotonic()
        result = run(inside + ["python", "-m", "agnoknot.cli", "deploy", "-m", "inventory-scale", "--wave-size",
                               str(k), *[a for d in devices(n) for a in ("-d", d)]], check=False)
        wall = time.monotonic() - started
        host_after = host_state()
        (out / f"{tag}.log").write_text(result.stdout + result.stderr)
        records = journal.read_text().splitlines() if journal.exists() else []
        record = json.loads(records[-1]) if len(records) > before else {}
        durations = record.get("durations", {})
        waves = durations.get("waves", [])
        return {"session": session, "state": "", "n": n, "k": k, "model": branch.upper(),
                "exit_code": result.returncode, "result": record.get("result"), "t0_s": durations.get("t0", 0.0),
                "waves_s": waves, "total_s": round(durations.get("t0", 0.0) + sum(waves), 2),
                "wall_s": round(wall, 2),
                "changed": sum(o["status"] == "confirmed" for o in record.get("outcome", {}).values()),
                **{f"{h}_before": host[h] for h in HOST}, **{f"{h}_after": host_after[h] for h in HOST}}

    runs = []
    deploy("a", max(args.n), max(args.n), "restore")
    for n, k, repeat in plan(args.n, args.k, args.repeats):
        for branch in ("b", "a"):
            row = deploy(branch, n, k, f"n{n}-k{k}-{repeat}-{branch}")
            row["repeat"] = repeat
            runs.append(row)
            print(f"N={n} k={k} #{repeat} {branch.upper()}: {row['result']}, {row['total_s']} s "
                  f"({len(row['waves_s'])} waves), confirmed {row['changed']}/{n}, load {row['load_before']}, "
                  f"{row['mhz_before']} MHz, {row['power_before'] or 'power unknown'}")
        write_runs(runs_csv, earlier + runs)
    write_summary(earlier + runs)
    bad = [r for r in runs if r["result"] != "deployed" or r["changed"] != r["n"]]
    print(f"session {session}: deployments {len(runs)}, not fully deployed {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
