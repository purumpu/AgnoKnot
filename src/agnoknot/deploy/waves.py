"""Deployment in waves: order of the devices, the threshold of failures, confirmation or rollback.

A wave is applied in parallel under the revert timers of its devices, one connection per device of the wave:
the pool of threads is as large as the wave. Only then is it judged:
f = failed / devices with a non-empty command set; if f > threshold the whole wave is rolled back
and later waves do not start, otherwise the failed devices are rolled back and the others confirmed.
A device that cannot be reached after its change waits for its timer and is checked against the copy.
A post-check that depends on a device not yet in its target state is skipped and made once more after
the last wave; what that final check finds is only reported.

Injected faults, for trials of the system only (DEV or DEV:KIND): postcheck fails the post-check, command
adds a command the device rejects in the middle of the change, mgmt asks the host to cut the management
link of the device after the change (a marker file in FAULT_MARKERS) until its revert timer fires.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from nornir.core.task import Result, Task

from agnoknot.deploy import collect, device, revert
from agnoknot.deploy.inventory import nornir
from agnoknot.model import Model
from agnoknot.secrets import Credentials

ROLE_ORDER = ("server", "edge", "access", "wan", "distribution", "core")

# Status of the operation; a device that needs intervention is a mark of the device, not a status.
DEPLOYED, PARTIAL, STOPPED = "deployed", "partially_deployed", "stopped"
PLANNED = "planned"
# States of a device.
UNCHANGED, CONFIRMED, ROLLED_BACK, NEEDS_INTERVENTION = "unchanged", "confirmed", "rolled_back", "needs_intervention"
UNREACHABLE, NOT_STARTED, PLANNED_CHANGE, FAILED = "unreachable", "not_started", "planned", "failed"
POSTCHECK_TRIES, POSTCHECK_DELAY = 4, 5
FAULTS = ("postcheck", "command", "mgmt")
BAD_COMMAND = {"ios": "agnoknot-injected-fault", "routeros": "/agnoknot-injected-fault",
               "linux": "agnoknot-injected-fault"}
FAULT_MARKERS = Path(os.environ.get("AGNOKNOT_FAULT_MARKERS", "/work/logs/faults/markers"))
CUT_WAIT = 5  # seconds the host has to cut the management link after the marker

clock = time.monotonic
sleep = time.sleep  # waiting for revert timers
pause = time.sleep  # between post-check attempts


def faults(inject) -> dict[str, str]:
    """Device -> kind of injected fault, from DEV (post-check) or DEV:KIND."""
    result = {}
    for item in inject:
        name, _, kind = item.partition(":")
        if (kind or "postcheck") not in FAULTS:
            raise ValueError(f"Unknown kind of fault in {item}: use one of {', '.join(FAULTS)}")
        result[name] = kind or "postcheck"
    return result


def cut_management(name: str, seconds: float) -> None:
    """Ask the host to cut the management link of the device for `seconds` and give it time to do so."""
    FAULT_MARKERS.mkdir(parents=True, exist_ok=True)
    (FAULT_MARKERS / f"{name}.mgmt").write_text(f"{max(seconds, 0):.0f}\n")
    pause(CUT_WAIT)


def split(model: Model, names: list[str], size: int) -> list[list[str]]:
    """Waves of `size` devices in ROLE_ORDER, then by name; a wave may span two roles."""
    ordered = sorted(names, key=lambda n: (ROLE_ORDER.index(model.devices[n].role), n))
    return [ordered[i:i + size] for i in range(0, len(ordered), max(size, 1))]


@dataclass
class DeviceRun:
    name: str
    platform: str
    plan: device.Plan | None = None
    before: str = ""
    deadline: float | None = None  # when the revert timer of the device fires
    errors: list[str] = field(default_factory=list)
    status: str = NOT_STARTED
    skipped: dict[str, str] = field(default_factory=dict)  # post-checks left for the final check
    final: list[str] | None = None  # problems the final check found; None if it was not made

    @property
    def changed(self) -> bool:
        """Takes part in the failure ratio: its command set is not empty, or it could not be read."""
        return self.plan is None or not self.plan.empty

    def summary(self) -> dict:
        return {"status": self.status, "commands": len(self.plan.shown()) if self.plan else None,
                "errors": self.errors, "warnings": self.plan.warnings if self.plan else [],
                "skipped": self.skipped, "final": self.final}


@dataclass
class Deployment:
    status: str
    waves: list[list[str]]
    devices: dict[str, DeviceRun]
    durations: dict = field(default_factory=dict)

    @property
    def intervention(self) -> list[str]:
        """Devices whose rollback did not restore the copy."""
        return sorted(n for n, r in self.devices.items() if r.status == NEEDS_INTERVENTION)


def _parallel(model: Model, names: list[str], workers: int, fn) -> dict[str, Exception | None]:
    """Run fn(name) on every device at once; the exception of each device, None on success."""
    if not names:
        return {}

    def task(t: Task) -> Result:
        fn(t.host.name)
        return Result(host=t.host)

    results = nornir(model, names, workers).run(task=task)
    return {n: (results[n][0].exception or RuntimeError("failed")) if results[n].failed else None for n in names}


def deploy(model: Model, names: list[str], creds: Credentials, size: int = 3, threshold: float = 0.34,
           timeout: int = 300, inject: set[str] = frozenset(), dry_run: bool = False) -> Deployment:
    """Deploy the reference to the devices wave by wave; with dry_run only plan the commands."""
    inject = faults(inject)
    runs = {n: DeviceRun(n, model.devices[n].platform) for n in names}
    waves = split(model, names, size)
    result = Deployment(PLANNED if dry_run else DEPLOYED, waves, runs, {"waves": [], "rollback": 0.0})
    stopped = False
    for wave in waves:
        if stopped:
            break
        started = clock()
        ready = {n for n, r in runs.items() if r.status in (CONFIRMED, UNCHANGED)}
        stopped = _wave(model, [runs[n] for n in wave], creds, threshold, timeout, inject, dry_run, size,
                        result.durations, ready)
        result.durations["waves"].append(round(clock() - started, 3))
    if dry_run:
        return result
    _final(model, [r for r in runs.values() if r.status == CONFIRMED and r.skipped], creds, size)
    states = {r.status for r in runs.values()}
    if stopped:
        result.status = STOPPED
    elif states & {ROLLED_BACK, UNREACHABLE, FAILED, NEEDS_INTERVENTION}:
        result.status = PARTIAL
    return result


def _postcheck(model, name: str, creds, skip) -> list[str]:
    """Post-check over a new session; links and routes need a moment, so it is repeated a few times."""
    dev = model.devices[name]
    for attempt in range(POSTCHECK_TRIES):
        if attempt:
            pause(POSTCHECK_DELAY)
        with collect.connect(dev, creds) as conn:
            outputs = [collect.read(conn, dev.platform, c) for c in device.postcheck_commands(dev)]
        problems = device.postcheck(model, dev, outputs, skip)
        if not problems:
            break
    return problems


def _final(model, runs: list[DeviceRun], creds, workers) -> None:
    """After the last wave: the post-checks skipped earlier; their problems are warnings, nothing is rolled back."""
    by_name = {r.name: r for r in runs}

    def final(name):
        run = by_name[name]
        problems = _postcheck(model, name, creds, ())
        run.final = [p for p in problems if any(p.startswith(s + " ") for s in run.skipped)]

    for name, exc in _parallel(model, list(by_name), workers, final).items():
        if exc is not None:
            by_name[name].final = [f"final check: {type(exc).__name__}: {creds.redact(str(exc))}"]


def _wave(model, wave: list[DeviceRun], creds, threshold, timeout, inject, dry_run, workers, durations,
          ready: set[str]) -> bool:
    """One wave; True if the threshold was exceeded and the deployment stops.

    ready: devices already in their target state; the devices of this wave join it once they are changed.
    """
    def start(name):
        run, dev = by_name[name], model.devices[name]
        with collect.connect(dev, creds) as conn:
            outputs = [collect.read(conn, dev.platform, c)
                       for c in [collect.RUNNING[dev.platform], *collect.ACCOUNTS.get(dev.platform, [])]]
            run.before = outputs[0]
            run.plan = device.plan(model, name, outputs[0], outputs[1:], creds)
            device.complete_undo(run.plan, [collect.read(conn, dev.platform, c)
                                            for c in device.verbose_commands(run.plan)])
            if dry_run or run.plan.empty:
                run.status = PLANNED_CHANGE if dry_run and not run.plan.empty else UNCHANGED
                return
            run.errors += revert.prepare(conn, run.plan)
            if run.errors:
                run.status = FAILED
                return
            if run.plan.prepare:  # the archive stays; a rollback returns to the state after it
                run.before = collect.read(conn, dev.platform, collect.RUNNING[dev.platform])
            run.deadline = clock() + revert.timer_seconds(dev.platform, timeout)
            run.errors += revert.protect(conn, run.plan, timeout)
            if not run.errors:  # never change a device without its timer
                plan = run.plan
                if inject.get(name) == "command":
                    half = (len(plan.commands) + 1) // 2
                    plan = replace(plan, commands=[*plan.commands[:half], BAD_COMMAND[dev.platform],
                                                   *plan.commands[half:]])
                run.errors += revert.apply(conn, plan, timeout)
        if inject.get(name) == "mgmt" and not run.errors:
            cut_management(name, run.deadline - clock())

    def check(name):
        run = by_name[name]
        run.skipped = device.waiting(model, model.devices[name], ready | in_target)
        run.errors += _postcheck(model, name, creds, run.skipped)
        if inject.get(name) == "postcheck":
            run.errors.append("injected fault")

    by_name = {r.name: r for r in wave}
    for name, exc in _parallel(model, list(by_name), workers, start).items():
        if exc is not None:
            run = by_name[name]
            run.errors.append(f"{type(exc).__name__}: {creds.redact(str(exc))}")
            run.status = UNREACHABLE if run.deadline is None else run.status
    if dry_run:
        return False
    applied = [r.name for r in wave if r.deadline is not None and not r.errors]
    in_target = set(applied) | {r.name for r in wave if r.status == UNCHANGED}
    for name, exc in _parallel(model, applied, workers, check).items():
        if exc is not None:
            by_name[name].errors.append(f"post-check: {type(exc).__name__}: {creds.redact(str(exc))}")

    changed = [r for r in wave if r.changed]
    failed = [r for r in changed if r.errors]
    f = len(failed) / len(changed) if changed else 0.0
    stop = f > threshold
    to_revert = [r for r in changed if r.deadline is not None and (stop or r.errors)]
    to_confirm = [r for r in changed if r.deadline is not None and r not in to_revert]
    started = clock()
    _finish(model, to_revert, to_confirm, creds, workers)
    durations["rollback"] = round(durations["rollback"] + (clock() - started if to_revert else 0.0), 3)
    return stop


SHOWN_DIFFERENCES = 10


def _judge(run: DeviceRun, dev, now: str) -> None:
    """Rolled back if the device equals its copy; otherwise the differing lines go to the errors."""
    diff = revert.difference(dev, run.before, now)
    run.status = NEEDS_INTERVENTION if diff else ROLLED_BACK
    if diff:
        more = f"; and {len(diff) - SHOWN_DIFFERENCES} more" if len(diff) > SHOWN_DIFFERENCES else ""
        run.errors.append("differs from the copy: " + "; ".join(diff[:SHOWN_DIFFERENCES]) + more)


def _finish(model, to_revert: list[DeviceRun], to_confirm: list[DeviceRun], creds, workers) -> None:
    """Confirm or roll back each device; one that cannot be reached is left to its timer and checked after it."""
    reverting = {r.name for r in to_revert}
    runs = {r.name: r for r in to_revert + to_confirm}

    def finish(name):
        run, dev = runs[name], model.devices[name]
        with collect.connect(dev, creds) as conn:
            if name in reverting:
                errors = revert.revert_now(conn, run.plan)
                now = collect.read(conn, dev.platform, collect.RUNNING[dev.platform])
                run.errors += [f"rollback: {e}" for e in errors]
                _judge(run, dev, now)
            else:
                errors = revert.confirm(conn, run.plan)
                if errors:
                    run.errors += [f"confirm: {e}" for e in errors]
                    raise RuntimeError("not confirmed")
                run.status = CONFIRMED
                run.errors += [f"accounts: {e}" for e in revert.remove_accounts(conn, run.plan)]

    lost = []
    for name, exc in _parallel(model, list(runs), workers, finish).items():
        if exc is not None:
            runs[name].errors.append(f"{type(exc).__name__}: {creds.redact(str(exc))}")
            lost.append(runs[name])
    if not lost:
        return
    # The timers of the lost devices fire on their own; wait for them and compare with the copies.
    sleep(max(0.0, max(r.deadline for r in lost) + revert.MARGIN - clock()))

    def verify(name):
        run, dev = runs[name], model.devices[name]
        run.status = NEEDS_INTERVENTION
        with collect.connect(dev, creds) as conn:
            now = collect.read(conn, dev.platform, collect.RUNNING[dev.platform])
        _judge(run, dev, now)

    for name, exc in _parallel(model, [r.name for r in lost], workers, verify).items():
        if exc is not None:
            runs[name].errors.append(f"after the timer: {type(exc).__name__}: {creds.redact(str(exc))}")

