"""Atomicity and isolation of deployment under injected faults, on the working lab.

Two models: A is the committed model the lab runs, B adds " rev B" to every interface description (and one
on srv1), so every device has a change. They are two branches of a clone of the repository in the system
container (/tmp), so the repository itself is not changed. One repeat of a scenario:
  deploy A (restore), deploy B with the faults of the scenario in waves of three (the default size),
  drift against B, drift against A.
The first wave is srv1, br1, vpn1: one fault in it stays below the threshold 0.34 and the other devices go on;
three faults exceed it, so the wave is rolled back and the later waves do not start.
A device equal to B is in the target state, equal to A in the previous one, otherwise in another one.
The fault 'mgmt' is made here: the system writes a marker after the change and this script cuts eth0 of
the device (netem loss 100 %) until the revert timer of the device has fired.

The operations go to their own journal and reports in lab/logs/faults/, not to the journal of the lab.
Writes experiments/results/faults_runs.csv, faults_devices.csv, faults_summary.csv, faults_cuts.csv.
Usage (root, working lab running and in sync): python experiments/faults/run.py [--repeats N] [SCENARIO ...]
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
LOGS = ROOT / "lab" / "logs" / "faults"  # /work/logs/faults in the system container
EXP = "/work/logs/faults"
SYSTEM = "clab-agnoknot-agnoknot"
WAVE, THRESHOLD, TIMEOUT = 3, 0.34, 120
SCENARIOS = {
    "ios:command": ["core2:command"], "ios:postcheck": ["core2"], "ios:mgmt": ["core2:mgmt"],
    "routeros:command": ["dist1:command"], "routeros:postcheck": ["dist1"], "routeros:mgmt": ["dist1:mgmt"],
    "linux:command": ["srv1:command"], "linux:postcheck": ["srv1"], "linux:mgmt": ["srv1:mgmt"],
    "isolation:1": ["br1"], "isolation:3": ["srv1", "br1", "vpn1"],
}
STATES = ("target", "previous", "other", "unknown")
DESCRIPTION = re.compile(r"(description: )([^,}\n]+)")
SRV1_PORT = "ipv4: 10.0.10.10/24}"


def model_b(devices_yaml: str) -> str:
    """devices.yaml of model B: every description gets ' rev B'; srv1 eth1 gets a description."""
    assert devices_yaml.count(SRV1_PORT) == 1, "srv1 eth1 is not where model B expects it"
    text = DESCRIPTION.sub(lambda m: f"{m.group(1)}{m.group(2).rstrip()} rev B", devices_yaml)
    return text.replace(SRV1_PORT, "ipv4: 10.0.10.10/24, description: dist1 rev B}")


def state(delta_a: float | None, delta_b: float | None) -> str:
    """Configuration of a device after the deployment of B: by drift against B and against A."""
    if delta_a is None or delta_b is None:
        return "unknown"
    if delta_b == 0:
        return "target"
    return "previous" if delta_a == 0 else "other"


def expected(name: str, faulty: set[str], stopped: bool) -> str:
    return "previous" if name in faulty or stopped else "target"


def summary(rows: list[dict]) -> list[dict]:
    """Per scenario and group (faulty or other devices): how many device results ended in each state."""
    out = {}
    for r in rows:
        key = (r["scenario"], "faulty" if r["faulty"] else "other")
        item = out.setdefault(key, {"scenario": key[0], "devices": key[1], "results": 0, "as_expected": 0,
                                    **{s: 0 for s in STATES}})
        item["results"] += 1
        item[r["state"]] += 1
        item["as_expected"] += r["state"] == r["expected"]
    return list(out.values())


def exec_args(clone: str) -> list[str]:
    return ["docker", "exec", "-i", "-w", clone, "-e", "AGNOKNOT_APPROLE=/run/approle/engineer",
            "-e", "PYTHONPATH=/work/repo/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", f"AGNOKNOT_JOURNAL={EXP}/journal.jsonl", "-e", f"AGNOKNOT_REPORTS={EXP}/reports",
            "-e", f"AGNOKNOT_FAULT_MARKERS={EXP}/markers", SYSTEM]


def run(cmd: list[str], stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if check and result.returncode:
        sys.exit(f"failed ({result.returncode}): {' '.join(cmd[-6:])}\n{result.stderr[-2000:]}")
    return result


class Lab:
    """The clone with branches a and b in the system container, and the operations of the system on it."""

    def __init__(self, clone: str):
        self.clone, self.exec = clone, exec_args("/work")
        git = ["git", "-C", clone, "-c", "user.name=experiment", "-c", "user.email=experiment@lab"]
        run(self.exec + ["git", "clone", "-q", "/work/repo", clone])
        run(self.exec + git + ["checkout", "-q", "-b", "a"])
        text = run(self.exec + ["cat", f"{clone}/inventory/devices.yaml"]).stdout
        run(self.exec + ["sh", "-c", f"cat > {clone}/inventory/devices.yaml"], stdin=model_b(text))
        run(self.exec + git + ["checkout", "-q", "-b", "b"])
        run(self.exec + git + ["commit", "-q", "-am", "Model B of the fault experiment"])
        self.exec = exec_args(clone)
        self.git = git

    def checkout(self, branch: str) -> None:
        run(self.exec + self.git + ["checkout", "-q", branch])

    def deploy(self, branch: str, faults: list[str], log: Path) -> tuple[int, float, dict]:
        self.checkout(branch)
        args = ["--wave-size", str(WAVE), "--threshold", str(THRESHOLD), "--confirm-timeout", str(TIMEOUT)]
        args += [a for f in faults for a in ("--inject-fault", f)]
        journal = LOGS / "journal.jsonl"
        before = len(journal.read_text().splitlines()) if journal.exists() else 0
        started = time.monotonic()
        result = run(self.exec + ["python", "-m", "agnoknot.cli", "deploy", "-m", "inventory", *args], check=False)
        elapsed = round(time.monotonic() - started, 2)
        log.write_text(result.stdout + result.stderr)
        records = journal.read_text().splitlines() if journal.exists() else []
        record = json.loads(records[-1]) if len(records) > before else {}
        return result.returncode, elapsed, record if record.get("operation") == "deploy" else {}

    def drift(self, branch: str) -> dict[str, float | None]:
        self.checkout(branch)
        result = run(self.exec + ["python", "-m", "agnoknot.cli", "drift", "-m", "inventory", "--json"], check=False)
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {}
        return {d["device"]: None if d["error"] else d["delta"] for d in report["devices"]}


class Cutter(threading.Thread):
    """Cuts the management link of a device when the system leaves a marker, for the seconds it asks."""

    def __init__(self, markers: Path):
        super().__init__(daemon=True)
        self.markers = markers
        # Markers left by earlier runs are not new: only a marker written after the start cuts a link.
        self.seen = {m.name: m.stat().st_mtime for m in markers.glob("*.mgmt")} if markers.is_dir() else {}
        self.cuts: list[dict] = []
        self.stop = threading.Event()

    def netem(self, name: str, loss: int) -> int:
        return run(["containerlab", "tools", "netem", "set", "-n", f"clab-agnoknot-{name}", "-i", "eth0",
                    "--loss", str(loss)], check=False).returncode

    def run(self) -> None:
        while not self.stop.is_set():
            for marker in sorted(self.markers.glob("*.mgmt")) if self.markers.is_dir() else []:
                if self.seen.get(marker.name) == marker.stat().st_mtime:
                    continue
                self.seen[marker.name] = marker.stat().st_mtime
                name, seconds = marker.stem, int(marker.read_text())
                started = time.monotonic()
                cut = self.netem(name, 100)
                try:
                    self.stop.wait(seconds)
                finally:
                    restored = self.netem(name, 0)
                self.cuts.append({"device": name, "asked_s": seconds, "cut_s": round(time.monotonic() - started, 1),
                                  "cut_ok": cut == 0, "restored_ok": restored == 0,
                                  "time": time.strftime("%Y-%m-%dT%H:%M:%S")})
            self.stop.wait(0.2)


def write(name: str, rows: list[dict]) -> None:
    if not rows:
        return
    with (RESULTS / name).open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("scenarios", nargs="*", help=f"default: all of {', '.join(SCENARIOS)}")
    args = parser.parse_args(argv)
    args.scenarios = args.scenarios or list(SCENARIOS)
    unknown = set(args.scenarios) - set(SCENARIOS)
    if unknown:
        parser.error(f"unknown scenarios: {', '.join(sorted(unknown))}")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = LOGS / stamp
    out.mkdir(parents=True, exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    lab = Lab(f"/tmp/exp-faults-{stamp}")
    cutter = Cutter(LOGS / "markers")
    cutter.start()
    runs, devices = [], []
    try:
        for scenario in args.scenarios:
            faults = SCENARIOS[scenario]
            faulty = {f.partition(":")[0] for f in faults}
            for repeat in range(1, args.repeats + 1):
                tag = f"{scenario.replace(':', '-')}-{repeat}"
                code, elapsed, _ = lab.deploy("a", [], out / f"{tag}-restore.log")
                if code:
                    print(f"{tag}: restore of A ended with {code}; see {out}", file=sys.stderr)
                code, elapsed, record = lab.deploy("b", faults, out / f"{tag}-deploy.log")
                to_b, to_a = lab.drift("b"), lab.drift("a")
                stopped = record.get("result") == "stopped"
                runs.append({"scenario": scenario, "repeat": repeat, "faults": " ".join(faults), "exit_code": code,
                             "result": record.get("result"), "elapsed_s": elapsed,
                             "rollback_s": record.get("durations", {}).get("rollback"),
                             "intervention": " ".join(record.get("intervention", []))})
                for name, outcome in sorted(record.get("outcome", {}).items()):
                    s = state(to_a.get(name), to_b.get(name))
                    devices.append({"scenario": scenario, "repeat": repeat, "device": name,
                                    "faulty": name in faulty, "status": outcome["status"],
                                    "delta_to_A": to_a.get(name), "delta_to_B": to_b.get(name), "state": s,
                                    "expected": expected(name, faulty, stopped)})
                done = [d for d in devices if d["scenario"] == scenario and d["repeat"] == repeat]
                print(f"{tag}: {runs[-1]['result']} in {elapsed} s, rollback {runs[-1]['rollback_s']} s, "
                      f"as expected {sum(d['state'] == d['expected'] for d in done)}/{len(done)}")
                write("faults_runs.csv", runs)
                write("faults_devices.csv", devices)
        lab.deploy("a", [], out / "final-restore.log")
    finally:
        cutter.stop.set()
        cutter.join()
    write("faults_summary.csv", summary(devices))
    write("faults_cuts.csv", cutter.cuts)
    return 0 if devices and all(d["state"] == d["expected"] for d in devices) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
