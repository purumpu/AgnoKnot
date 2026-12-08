"""Extensibility: a fourth platform (VyOS) is added for rendering and comparison with saved files.

Checked: rendering and Dry-Run on files need no change of verify, deploy and drift. Not checked:
deployment on VyOS; for it deploy gets only the parts of the platform: reading and post-check commands,
the rule that removes a configuration line, and the auto-revert. Those places are found in the code and
listed in experiments/results/extensibility_deploy_gaps.csv with their current line numbers.

A copy of the working tree becomes a temporary Git repository with two commits: the system as it is,
and the system with VyOS (template, platform and Netmiko type in the schema, an example model where
wan1 runs VyOS). The diff between them is counted per module; verify, deploy and drift must not change.
In the copy, the example model is validated and rendered, and a Dry-Run on saved files must find
exactly the two manual changes made to the current configuration of wan1. The tests of the system run there.

Writes experiments/results/extensibility_diff.csv, extensibility_checks.csv, extensibility_deploy_gaps.csv.
Usage: python experiments/extensibility/run.py
"""

from __future__ import annotations

import csv
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
RESULTS = ROOT / "experiments" / "results"
UNCHANGED = ("verify", "deploy", "drift")
DEVICE = "wan1"
MODEL = "inventory-vyos"
# Tests of the experiment scripts expect the system without VyOS; in the copy they are left out.
OWN_TESTS = "tests/test_experiments.py"
# Two manual changes on the device: a description edited and a route added.
EDITED = ("set interfaces ethernet 'eth1' description 'vpn1'", "set interfaces ethernet 'eth1' description 'vpn1 temp'")
ADDED = "set protocols static route '10.99.0.0/16' next-hop '172.16.0.1'"


# Places of deploy that depend on the platform: (file, text that starts the place, kind, what VyOS would need).
DEPLOY_GAPS = [
    ("src/agnoknot/deploy/collect.py", "RUNNING = {", "reading",
     "command that reads the running configuration: show configuration commands"),
    ("src/agnoknot/deploy/device.py", "CHECKS = {", "post-check",
     "commands of the post-check: interfaces, static routes, ping"),
    ("src/agnoknot/deploy/device.py", "def _up_interfaces(", "post-check",
     "which interfaces are up in the output of show interfaces"),
    ("src/agnoknot/deploy/device.py", "def _route_line(", "post-check",
     "whether a static route is selected in the output of show ip route"),
    ("src/agnoknot/deploy/revert.py", "ERRORS = {", "auto-revert",
     "error markers in the output of applied commands"),
    ("src/agnoknot/deploy/revert.py", "def timer_seconds(", "auto-revert",
     "unit of the revert timer: commit-confirm counts minutes"),
    ("src/agnoknot/deploy/revert.py", "def protect(", "auto-revert",
     "backup before the change"),
    ("src/agnoknot/deploy/revert.py", "def apply(", "auto-revert",
     "apply under the timer: configure, set/delete, commit-confirm N"),
    ("src/agnoknot/deploy/revert.py", "def confirm(", "auto-revert",
     "confirm the change: confirm, save"),
    ("src/agnoknot/deploy/revert.py", "def revert_now(", "auto-revert",
     "roll back at once: rollback to the saved revision"),
    ("src/agnoknot/deploy/device.py", "def plan(", "line removal",
     "how a device line is removed: delete instead of no; set lines are flat, not nested sections"),
    ("src/agnoknot/deploy/device.py", "def _negation(", "line removal",
     "negation of a line: delete <path> for VyOS"),
]


def deploy_gaps() -> list[dict]:
    """The places of DEPLOY_GAPS with their line numbers in the current code."""
    rows = []
    for path, start, kind, need in DEPLOY_GAPS:
        lines = (ROOT / path).read_text().splitlines()
        found = [i for i, line in enumerate(lines, 1) if line.startswith(start)]
        if len(found) != 1:
            raise ValueError(f"{path}: cannot find the place '{start}'")
        rows.append({"file": path, "place": start.removeprefix("def ").rstrip("(={ "), "line": found[0],
                     "kind": kind, "needed_for_vyos": need})
    return rows


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=experiment", "-c", "user.email=experiment@lab.invalid", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout


def snapshot(dst: Path) -> None:
    """Tracked and new files of the working tree, without editor settings."""
    for name in git(ROOT, "ls-files", "-co", "--exclude-standard").splitlines():
        if name.split("/")[0].startswith("."):
            continue
        target = dst / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)


def schema_with_vyos(text: str) -> str:
    """The schema with VyOS as a platform and its Netmiko type; the rest of the file is kept as it is."""
    edits = [
        ('"netmiko": {"enum": ["cisco_ios", "mikrotik_routeros", "linux"]},',
         '"netmiko": {"enum": ["cisco_ios", "mikrotik_routeros", "linux", "vyos"]},'),
        ('"platform": {"enum": ["ios", "routeros", "linux"]},',
         '"platform": {"enum": ["ios", "routeros", "linux", "vyos"]},'),
        ('''            "netmiko": {"const": "linux"}}}}}
        }
      ],''', '''            "netmiko": {"const": "linux"}}}}}
        },
        {
          "if": {"properties": {"platform": {"const": "vyos"}}},
          "then": {"properties": {"management": {"properties": {
            "netmiko": {"const": "vyos"}}}}}
        }
      ],'''),
    ]
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"schema has changed, cannot add VyOS at: {old[:40]}")
        text = text.replace(old, new)
    return text


def devices_with_vyos(text: str) -> str:
    """The devices of the working model with wan1 on VyOS: platform and Netmiko type."""
    edits = [(f"  - name: {DEVICE}\n    platform: linux\n", f"  - name: {DEVICE}\n    platform: vyos\n"),
             ("ipv4: 10.255.0.43/24, netmiko: linux}", "ipv4: 10.255.0.43/24, netmiko: vyos}")]
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(f"model has changed, cannot move {DEVICE} to VyOS at: {old.strip()}")
        text = text.replace(old, new)
    return text


def add_vyos(repo: Path) -> None:
    template = repo / "src" / "agnoknot" / "render" / "templates" / "vyos" / "config.j2"
    template.parent.mkdir(parents=True)
    shutil.copy2(HERE / "vyos" / "config.j2", template)
    schema = repo / "src" / "agnoknot" / "model" / "schema.json"
    schema.write_text(schema_with_vyos(schema.read_text()))
    shutil.copytree(repo / "inventory", repo / MODEL)
    devices = repo / MODEL / "devices.yaml"
    devices.write_text(devices_with_vyos(devices.read_text()))


def area_of(path: str) -> str:
    """Module of src/agnoknot/<module>/..., otherwise the top directory or file."""
    parts = path.split("/")
    if parts[:2] == ["src", "agnoknot"] and len(parts) > 3:
        return parts[2]
    return parts[0]


def numstat(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        added, deleted, path = line.split("\t")
        rows.append({"file": path, "area": area_of(path), "added": int(added), "deleted": int(deleted)})
    return rows


def manual_changes(intended: str) -> str:
    """The current configuration of the device: the intended one with the two manual changes."""
    if intended.count(EDITED[0]) != 1:
        raise ValueError(f"{DEVICE}: no line {EDITED[0]!r} to edit")
    return intended.replace(EDITED[0], EDITED[1]) + ADDED + "\n"


def found_exactly(output: str) -> bool:
    """The Dry-Run reports L+ = the two device lines and L- = the replaced reference line, nothing else.

    The diff runs from the current configuration to the intended one: '-' marks device lines, '+' reference lines.
    """
    lines = output.splitlines()
    on_device = {l[1:] for l in lines if l.startswith("-") and not l.startswith("---")}
    in_reference = {l[1:] for l in lines if l.startswith("+") and not l.startswith("+++")}
    return (bool(lines) and lines[0].startswith(f"{DEVICE}: +2 -1 ")
            and on_device == {EDITED[1], ADDED} and in_reference == {EDITED[0]})


def main() -> int:
    checks = []
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        snapshot(repo)
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "System as it is")
        add_vyos(repo)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "Add VyOS")
        rows = numstat(git(repo, "diff", "--numstat", "HEAD~1", "HEAD"))

        env = {**os.environ, "PYTHONPATH": str(repo / "src"), "PYTHONDONTWRITEBYTECODE": "1"}

        def run(step: str, *args: str, ok_code: int = 0, check=None, summary_last: bool = False) -> str:
            done = subprocess.run([sys.executable, *args], cwd=repo, env=env, capture_output=True, text=True)
            ok = done.returncode == ok_code and (check is None or check(done.stdout))
            lines = done.stdout.strip().splitlines() or done.stderr.strip().splitlines() or [""]
            checks.append({"step": step, "command": " ".join(args), "exit_code": done.returncode,
                           "ok": ok, "detail": lines[-1 if summary_last else 0].strip("= ")})
            return done.stdout

        run("model is valid", "-m", "agnoknot.cli", "validate", "-m", MODEL)
        run("all devices rendered", "-m", "agnoknot.cli", "render", "-m", MODEL, "-o", "out")
        running = repo / "running"
        running.mkdir()
        (running / f"{DEVICE}.cfg").write_text(manual_changes((repo / "out" / f"{DEVICE}.cfg").read_text()))
        run("Dry-Run on files finds the two manual changes", "-m", "agnoknot.cli", "diff", "running",
            "-m", MODEL, "-d", DEVICE, ok_code=1, check=found_exactly)
        (running / f"{DEVICE}.cfg").write_text((repo / "out" / f"{DEVICE}.cfg").read_text())
        run("Dry-Run on files: no difference after the changes are undone", "-m", "agnoknot.cli", "diff",
            "running", "-m", MODEL, "-d", DEVICE)
        run("all tests pass with VyOS added", "-m", "pytest", "-p", "no:cacheprovider", f"--ignore={OWN_TESTS}",
            summary_last=True)
        rendered = (repo / "out" / f"{DEVICE}.cfg").read_text()

    for area in UNCHANGED:
        checks.append({"step": f"no file of {area} changed", "command": "git diff --numstat",
                       "exit_code": 0, "ok": not any(r["area"] == area for r in rows), "detail": ""})
    gaps = deploy_gaps()
    checks.append({"step": "deployment on VyOS", "command": "", "exit_code": "", "ok": "not tested",
                   "detail": f"deploy would be extended in {len(gaps)} places: extensibility_deploy_gaps.csv"})
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "extensibility_diff.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("file", "area", "added", "deleted"))
        writer.writeheader()
        writer.writerows(rows)
    with (RESULTS / "extensibility_checks.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("step", "command", "exit_code", "ok", "detail"))
        writer.writeheader()
        writer.writerows(checks)
    with (RESULTS / "extensibility_deploy_gaps.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("file", "place", "line", "kind", "needed_for_vyos"))
        writer.writeheader()
        writer.writerows(gaps)
    (RESULTS / "extensibility_wan1_vyos.cfg").write_text(rendered)
    for r in rows:
        print(f"{r['area']:>16}  +{r['added']:<4} -{r['deleted']:<4} {r['file']}")
    for c in checks:
        mark = "NOT TESTED" if c["ok"] == "not tested" else "PASS" if c["ok"] else "FAIL"
        print(f"{mark} {c['step']}" + (f": {c['detail']}" if c["detail"] else ""))
    for g in gaps:
        print(f"  {g['kind']:>12}  {g['file']}:{g['line']}  {g['place']}")
    return 0 if all(c["ok"] for c in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
