"""Command line interface on model and configuration files."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from agnoknot.cli.__main__ import app

ROOT = Path(__file__).parent.parent
DATA = Path(__file__).parent / "data"
runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, [str(a) for a in args])


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path) -> Path:
    """A Git repository with the lab model committed in inventory/."""
    shutil.copytree(ROOT / "inventory", tmp_path / "inventory")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "Add model")
    return tmp_path


def edit_devices(repo: Path, change) -> None:
    path = repo / "inventory" / "devices.yaml"
    data = yaml.safe_load(path.read_text())
    change({d["name"]: d for d in data["devices"]})
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def test_validate():
    """A valid model is accepted."""
    result = run("validate", "-m", ROOT / "inventory")
    assert result.exit_code == 0
    assert "9 devices, 11 links, 2 VLANs" in result.output


def test_validate_reports_issues(tmp_path, five_nodes_data):
    """Schema violations are listed and the exit code is 1."""
    five_nodes_data["devices"][0]["platform"] = "junos"
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(five_nodes_data))
    result = run("validate", "-m", tmp_path / "m.yaml")
    assert result.exit_code == 1
    assert "'junos' is not one of" in result.output


def test_verify_change_file():
    """A change from a file is rejected with the violated condition."""
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", DATA / "changes" / "disable_v4_v5.yaml")
    assert result.exit_code == 1
    assert "Decision: rejected" in result.output and "C1:" in result.output


@pytest.mark.parametrize("mode", [[], ["--full"]])
def test_verify_forwarding_loop_in_both_modes(mode):
    """A forwarding loop is found by the incremental and by the full check."""
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", DATA / "changes" / "mutual_routes.yaml", *mode)
    assert result.exit_code == 1
    assert "C3: prefix 10.0.70.0/24" in result.output


def test_verify_base_admits_unchanged_model(repo):
    """The working copy equal to HEAD is an empty, admitted change."""
    result = run("verify", "-m", repo / "inventory")
    assert result.exit_code == 0, result.output
    assert "0 links added, 0 removed, 0 attribute changes" in result.output


def test_verify_base_rejects_working_copy_change(repo):
    """Delta between HEAD and the working copy is checked."""
    edit_devices(repo, lambda d: d["dist1"]["interfaces"][2].update(enabled=False))
    result = run("verify", "-m", repo / "inventory", "--json")
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report["decision"] == "rejected"
    assert [v["nodes"] for v in report["violations"]] == [["srv1"]]


def test_verify_base_against_older_commit(repo):
    """Any commit can be the base; the committed change is then part of Delta."""
    edit_devices(repo, lambda d: d["core1"]["interfaces"][0].update(description="to core2"))
    git(repo, "commit", "-q", "-am", "Change description")
    assert "0 attribute changes" in run("verify", "-m", repo / "inventory").output
    result = run("verify", "-m", repo / "inventory", "--base", "HEAD~1")
    assert result.exit_code == 0
    assert "1 attribute changes" in result.output


def commit_with_extra_management_field(repo: Path) -> str:
    """A commit whose model has a management field the current schema does not know; HEAD drops it again."""
    edit_devices(repo, lambda d: d["core1"]["management"].update(driver="old"))
    git(repo, "commit", "-q", "-am", "Model of an older version")
    old = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    edit_devices(repo, lambda d: d["core1"]["management"].pop("driver"))
    git(repo, "commit", "-q", "-am", "Current model")
    return old


@pytest.mark.parametrize("break_c1", [False, True])
def test_verify_against_a_base_the_schema_rejects_checks_the_whole_model(repo, break_c1):
    old = commit_with_extra_management_field(repo)
    if break_c1:
        edit_devices(repo, lambda d: d["dist1"]["interfaces"][2].update(enabled=False))
    result = run("verify", "-m", repo / "inventory", "--base", old)
    assert result.exit_code == (1 if break_c1 else 0), result.output
    assert f"schema: Model at {old[:7]} does not match the current schema; the change is checked in full" in result.output
    assert "the whole working model is checked" in result.output
    assert ("C1:" in result.output) == break_c1


def test_working_copy_is_still_checked_strictly_against_such_a_base(repo):
    old = commit_with_extra_management_field(repo)
    edit_devices(repo, lambda d: d["sw1"]["management"].update(driver="old"))
    result = run("verify", "-m", repo / "inventory", "--base", old)
    assert result.exit_code == 1 and "Cannot read the model" in result.output


def test_verify_unknown_base(repo):
    """An unknown commit is reported, not treated as an empty model."""
    result = run("verify", "-m", repo / "inventory", "--base", "no-such-ref")
    assert result.exit_code == 1
    assert "Cannot read the model" in result.output


def test_verify_bad_change_file(tmp_path):
    """An unreadable change file stops the check."""
    (tmp_path / "c.yaml").write_text("removed_links: []\n")
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", tmp_path / "c.yaml")
    assert result.exit_code == 1
    assert "unknown change sections" in result.output


def test_render_to_directory(tmp_path):
    """Configurations of all devices are written as files equal to the references."""
    result = run("render", "-m", ROOT / "inventory", "-o", tmp_path)
    assert result.exit_code == 0
    for golden in (Path(__file__).parent / "golden").glob("*.cfg"):
        assert (tmp_path / golden.name).read_text() == golden.read_text()


def test_render_to_stdout():
    """Selected devices are printed with a header each."""
    result = run("render", "-m", ROOT / "inventory", "-d", "srv1", "-d", "br1")
    assert result.exit_code == 0
    assert result.output.index("### br1") < result.output.index("/system identity set name=br1")
    assert "### srv1\nfrr defaults traditional" in result.output


def test_render_errors(five_nodes_data, tmp_path):
    """Unknown devices and unsupported settings stop generation."""
    assert run("render", "-m", ROOT / "inventory", "-d", "nope").exit_code == 1
    five_nodes_data["devices"][2]["stp"]["mode"] = "pvst"
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(five_nodes_data))
    result = run("render", "-m", tmp_path / "m.yaml")
    assert result.exit_code == 1
    assert "not supported on RouterOS" in result.output


def test_diff_in_sync():
    """Saved device configurations equal to the intended ones give exit code 0."""
    result = run("diff", DATA / "running", "-m", ROOT / "inventory", "-d", "core1", "-d", "dist1", "-d", "wan1")
    assert result.exit_code == 0
    assert result.output.splitlines() == ["core1: in sync", "dist1: in sync", "wan1: in sync"]


def test_diff_shows_difference(tmp_path):
    """A difference is shown as a unified diff; a missing file is reported."""
    text = (DATA / "running" / "wan1.cfg").read_text().replace("description br1", "description old")
    (tmp_path / "wan1.cfg").write_text(text)
    result = run("diff", tmp_path, "-m", ROOT / "inventory", "-d", "wan1", "-d", "srv1")
    assert result.exit_code == 1
    assert "wan1: +1 -1" in result.output
    assert "+interface eth2 > description br1" in result.output
    assert "srv1: no current configuration" in result.output
