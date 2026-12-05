"""Regression on the running lab: run in the system container with make test-lab, never by plain pytest."""

import subprocess
import sys

import pytest

pytestmark = pytest.mark.lab


def agnoknot(*args: str) -> subprocess.CompletedProcess:
    """The command line as the lab runs it; role, journal and reports come from the environment of make."""
    return subprocess.run([sys.executable, "-m", "agnoknot.cli", *args, "-m", "inventory"],
                          capture_output=True, text=True, timeout=1800)


def test_full_deployment_leaves_no_drift():
    deploy = agnoknot("deploy")
    assert deploy.returncode == 0, deploy.stdout + deploy.stderr
    assert "Result: deployed" in deploy.stdout
    drift = agnoknot("drift")
    assert drift.returncode == 0, drift.stdout + drift.stderr
    devices = [l for l in drift.stdout.splitlines()[1:] if l and not l.startswith(" ")]
    assert devices and all(l.endswith(": in sync") for l in devices), drift.stdout
