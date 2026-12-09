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

A faulty device counts only if its status shows the injected fault itself (the injected error, the refused
command, an actual cut of its management link); otherwise, for example when it could not be read before the
change, its result is 'invalid': kept with the reason, but outside the share of results as expected.
Restoring A is checked by a drift against A; one more attempt, then the experiment stops.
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
# What shows that the fault was injected: the error the system adds, or the device refusing the bad command.
INJECTED = {"postcheck": re.compile(r"^injected fault$"),
            "command": re.compile(r"agnoknot-injected-fault|^% Invalid input")}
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


def kinds(faults: list[str]) -> dict[str, str]:
    """Device -> kind of its injected fault (DEV means a failed post-check)."""
    return {f.partition(":")[0]: f.partition(":")[2] or "postcheck" for f in faults}


def short(error: str) -> str:
    return " ".join(error.split())[:160]


def not_injected(kind: str, outcome: dict, cut: bool) -> str | None:
    """Why the status of a faulty device does not show its injected fault; None if it does."""
    if kind == "mgmt":
        injected = cut and outcome["status"] != "unreachable"
    else:
        injected = any(INJECTED[kind].search(e) for e in outcome["errors"])
    if injected:
        return None
    first = short(outcome["errors"][0]) if outcome["errors"] else "no error"
    return f"fault not injected: {outcome['status']}: {first}"


def out_of_sync(deltas: dict[str, float | None], why: dict[str, str]) -> list[str]:
    """Devices not in sync with the model after a drift: their delta or the error of the reading."""
    if "*" in why:
        return [why["*"]]
    return [f"{n}: {short(why[n]) if n in why else f'delta {d}'}" for n, d in sorted(deltas.items()) if d != 0]


def device_row(scenario: str, repeat: int, name: str, outcome: dict, faults: dict[str, str], stopped: bool,
               cut: set[str], drift_a: tuple[dict, dict], drift_b: tuple[dict, dict]) -> dict:
    """One device after one run: its state by the two drifts, the expected one, the result and its reason."""
    (to_a, why_a), (to_b, why_b) = drift_a, drift_b
    s = state(to_a.get(name), to_b.get(name))
    want = expected(name, set(faults), stopped)
    reasons = [f"drift {side}: {short(why.get(name) or why.get('*'))}"
               for side, why in (("B", why_b), ("A", why_a)) if why.get(name) or why.get("*")]
    invalid = not_injected(faults[name], outcome, name in cut) if name in faults else None
    result = "invalid" if invalid else "as_expected" if s == want else "unexpected"
    return {"scenario": scenario, "repeat": repeat, "device": name, "faulty": name in faults,
            "status": outcome["status"], "delta_to_A": to_a.get(name), "delta_to_B": to_b.get(name), "state": s,
            "expected": want, "result": result, "reason": "; ".join(([invalid] if invalid else []) + reasons)}


def summary(rows: list[dict]) -> list[dict]:
    """Per scenario and group (faulty or other devices): how many device results ended in each state."""
    out = {}
    for r in rows:
        key = (r["scenario"], "faulty" if r["faulty"] else "other")
        item = out.setdefault(key, {"scenario": key[0], "devices": key[1], "results": 0, "as_expected": 0,
                                    **{s: 0 for s in STATES}, "invalid": 0})
        if r["result"] == "invalid":
            item["invalid"] += 1
            continue
        item["results"] += 1
        item[r["state"]] += 1
        item["as_expected"] += r["result"] == "as_expected"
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

    def drift(self, branch: str) -> tuple[dict[str, float | None], dict[str, str]]:
        """Delta of every device (None if it was not read) and the errors of reading, '*' for the whole run."""
        self.checkout(branch)
        result = run(self.exec + ["python", "-m", "agnoknot.cli", "drift", "-m", "inventory", "--json"], check=False)
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {}, {"*": f"drift exited with {result.returncode}: {short(result.stderr[-300:])}"}
        return ({d["device"]: None if d["error"] else d["delta"] for d in report["devices"]},
                {d["device"]: d["error"] for d in report["devices"] if d["error"]})

    def restore(self, log: Path) -> list[str]:
        """Deploy A and check it by a drift against A; one more attempt. What stayed out of sync, per attempt."""
        problems = []
        for attempt in (1, 2):
            self.deploy("a", [], log.with_name(log.stem + ("" if attempt == 1 else "-again") + log.suffix))
            off = out_of_sync(*self.drift("a"))
            if not off:
                return problems
            problems.append(f"attempt {attempt}: " + "; ".join(off))
        raise OutOfSync(problems)


class OutOfSync(Exception):
    """The lab did not come back to model A."""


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
    stopped_early = False
    try:
        for scenario in args.scenarios:
            faults = SCENARIOS[scenario]
            faulty = {f.partition(":")[0] for f in faults}
            for repeat in range(1, args.repeats + 1):
                tag = f"{scenario.replace(':', '-')}-{repeat}"
                try:
                    restore_errors = lab.restore(out / f"{tag}-restore.log")
                except OutOfSync as e:
                    print(f"{tag}: the lab did not come back to A, stopped: {' | '.join(e.args[0])}", file=sys.stderr)
                    stopped_early = True
                    break
                cuts = len(cutter.cuts)
                code, elapsed, record = lab.deploy("b", faults, out / f"{tag}-deploy.log")
                (to_b, why_b), (to_a, why_a) = lab.drift("b"), lab.drift("a")
                cut = {c["device"] for c in cutter.cuts[cuts:]}
                stopped = record.get("result") == "stopped"
                runs.append({"scenario": scenario, "repeat": repeat, "faults": " ".join(faults), "exit_code": code,
                             "result": record.get("result"), "elapsed_s": elapsed,
                             "rollback_s": record.get("durations", {}).get("rollback"),
                             "intervention": " ".join(record.get("intervention", [])),
                             "restore_errors": " | ".join(restore_errors)})
                for name, outcome in sorted(record.get("outcome", {}).items()):
                    devices.append(device_row(scenario, repeat, name, outcome, kinds(faults), stopped, cut,
                                              (to_a, why_a), (to_b, why_b)))
                done = [d for d in devices if d["scenario"] == scenario and d["repeat"] == repeat]
                print(f"{tag}: {runs[-1]['result']} in {elapsed} s, rollback {runs[-1]['rollback_s']} s, "
                      f"as expected {sum(d['result'] == 'as_expected' for d in done)}/"
                      f"{sum(d['result'] != 'invalid' for d in done)}, invalid {sum(d['result'] == 'invalid' for d in done)}")
                write("faults_runs.csv", runs)
                write("faults_devices.csv", devices)
            if stopped_early:
                break
        if not stopped_early:
            lab.deploy("a", [], out / "final-restore.log")
    finally:
        cutter.stop.set()
        cutter.join()
    write("faults_summary.csv", summary(devices))
    write("faults_cuts.csv", cutter.cuts)
    valid = [d for d in devices if d["result"] != "invalid"]
    return 0 if valid and not stopped_early and all(d["result"] == "as_expected" for d in valid) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
