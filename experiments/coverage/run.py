"""Line coverage of the code by tests, per module; all tests run by one command.

Writes experiments/results/coverage.csv (one row per module and a total row) and
experiments/results/coverage_run.csv (the command, the test counts and the time).
Tests marked lab need the running lab and are not run here (addopts of pyproject.toml).
Usage: python experiments/coverage/run.py
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
MODULES = ("model", "verify", "render", "deploy", "drift", "secrets", "cli")
FIELDS = ("module", "files", "statements", "missed", "coverage_pct")
RUN_FIELDS = ("command", "passed", "skipped", "failed", "errors", "coverage_pct", "duration_s")
COMMAND = ["-m", "pytest", "-p", "no:cacheprovider", "--cov=agnoknot"]


def module_of(path: str) -> str:
    """'deploy' for agnoknot/deploy/waves.py; a file directly in agnoknot/ is its own module."""
    parts = Path(path).parts
    inside = parts[parts.index("agnoknot") + 1:]
    return inside[0] if len(inside) > 1 else Path(inside[0]).stem


def by_module(report: dict) -> list[dict]:
    """Rows of the modules in MODULES order, then any other, then the total."""
    sums: dict[str, list[int]] = {}
    for path, data in report["files"].items():
        s = data["summary"]
        row = sums.setdefault(module_of(path), [0, 0, 0])
        row[0] += 1
        row[1] += s["num_statements"]
        row[2] += s["missing_lines"]
    names = [m for m in MODULES if m in sums] + sorted(n for n in set(sums) - set(MODULES) if sums[n][1])
    total = [sum(v[i] for v in sums.values()) for i in range(3)]

    def row(name, files, statements, missed):
        pct = 100.0 * (statements - missed) / statements if statements else 100.0
        return {"module": name, "files": files, "statements": statements, "missed": missed,
                "coverage_pct": f"{pct:.1f}"}

    return [row(n, *sums[n]) for n in names] + [row("total", *total)]


def summary(junit: str) -> dict[str, int]:
    """Test counts from the JUnit XML report of pytest."""
    suite = ET.fromstring(junit)
    suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
    tests, skipped, failed, errors = (int(suite.get(k, 0)) for k in ("tests", "skipped", "failures", "errors"))
    return {"passed": tests - skipped - failed - errors, "skipped": skipped, "failed": failed, "errors": errors}


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        report_path, junit_path = Path(tmp) / "coverage.json", Path(tmp) / "junit.xml"
        args = [sys.executable, *COMMAND, f"--cov-report=json:{report_path}", f"--junitxml={junit_path}"]
        started = time.monotonic()
        done = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        duration = time.monotonic() - started
        if not (report_path.exists() and junit_path.exists()):
            print(done.stdout + done.stderr, file=sys.stderr)
            return 1
        rows = by_module(json.loads(report_path.read_text()))
        counts = summary(junit_path.read_text())

    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "coverage.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    with (RESULTS / "coverage_run.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=RUN_FIELDS)
        writer.writeheader()
        writer.writerow({"command": "python " + " ".join(COMMAND), **counts,
                         "coverage_pct": rows[-1]["coverage_pct"], "duration_s": f"{duration:.1f}"})
    print(", ".join(f"{k} {v}" for k, v in counts.items()))
    for r in rows:
        print(f"{r['module']:>8}: {r['coverage_pct']:>5} % of {r['statements']} statements")
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
