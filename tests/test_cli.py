"""Command line interface on model and configuration files."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from agnoknot.cli import app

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
    """ФВ-1, ФВ-2: a valid model is accepted."""
    result = run("validate", "-m", ROOT / "inventory")
    assert result.exit_code == 0
    assert "9 devices, 11 links, 2 VLANs" in result.output


def test_validate_reports_issues(tmp_path, five_nodes_data):
    """ФВ-2: schema violations are listed and the exit code is 1."""
    five_nodes_data["devices"][0]["platform"] = "junos"
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(five_nodes_data))
    result = run("validate", "-m", tmp_path / "m.yaml")
    assert result.exit_code == 1
    assert "'junos' is not one of" in result.output


def test_verify_change_file():
    """ФВ-6: a change from a file is rejected with the violated condition."""
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", DATA / "changes" / "disable_v4_v5.yaml")
    assert result.exit_code == 1
    assert "Decision: rejected" in result.output and "C1:" in result.output


@pytest.mark.parametrize("mode", [[], ["--full"]])
def test_verify_forwarding_loop_in_both_modes(mode):
    """ФВ-5, НФВ-2: a forwarding loop is found by the incremental and by the full check."""
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", DATA / "changes" / "mutual_routes.yaml", *mode)
    assert result.exit_code == 1
    assert "C3: prefix 10.0.70.0/24" in result.output


def test_verify_base_admits_unchanged_model(repo):
    """ФВ-3, ФВ-6: the working copy equal to HEAD is an empty, admitted change."""
    result = run("verify", "-m", repo / "inventory")
    assert result.exit_code == 0, result.output
    assert "0 links added, 0 removed, 0 attribute changes" in result.output


def test_verify_base_rejects_working_copy_change(repo):
    """ФВ-3, ФВ-6: Delta between HEAD and the working copy is checked (scenario П-4)."""
    edit_devices(repo, lambda d: d["dist1"]["interfaces"][2].update(enabled=False))
    result = run("verify", "-m", repo / "inventory", "--json")
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report["decision"] == "rejected"
    assert [v["nodes"] for v in report["violations"]] == [["srv1"]]


def test_verify_base_against_older_commit(repo):
    """ФВ-3: any commit can be the base; the committed change is then part of Delta."""
    edit_devices(repo, lambda d: d["core1"]["interfaces"][0].update(description="to core2"))
    git(repo, "commit", "-q", "-am", "Change description")
    assert "0 attribute changes" in run("verify", "-m", repo / "inventory").output
    result = run("verify", "-m", repo / "inventory", "--base", "HEAD~1")
    assert result.exit_code == 0
    assert "1 attribute changes" in result.output


def test_verify_unknown_base(repo):
    """ФВ-3: an unknown commit is reported, not treated as an empty model."""
    result = run("verify", "-m", repo / "inventory", "--base", "no-such-ref")
    assert result.exit_code == 1
    assert "Cannot read the model" in result.output


def test_verify_bad_change_file(tmp_path):
    """ФВ-6: an unreadable change file stops the check."""
    (tmp_path / "c.yaml").write_text("removed_links: []\n")
    result = run("verify", "-m", DATA / "five_nodes.yaml", "--change", tmp_path / "c.yaml")
    assert result.exit_code == 1
    assert "unknown change sections" in result.output


def test_render_to_directory(tmp_path):
    """ФВ-7: configurations of all devices are written as files equal to the references."""
    result = run("render", "-m", ROOT / "inventory", "-o", tmp_path)
    assert result.exit_code == 0
    for golden in (Path(__file__).parent / "golden").glob("*.cfg"):
        assert (tmp_path / golden.name).read_text() == golden.read_text()


def test_render_to_stdout():
    """ФВ-7: selected devices are printed with a header each."""
    result = run("render", "-m", ROOT / "inventory", "-d", "srv1", "-d", "br1")
    assert result.exit_code == 0
    assert result.output.index("### br1") < result.output.index("/system identity set name=br1")
    assert "### srv1\nfrr defaults traditional" in result.output


def test_render_errors(five_nodes_data, tmp_path):
    """ФВ-7: unknown devices and unsupported settings stop generation."""
    assert run("render", "-m", ROOT / "inventory", "-d", "nope").exit_code == 1
    five_nodes_data["devices"][2]["stp"]["mode"] = "pvst"
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(five_nodes_data))
    result = run("render", "-m", tmp_path / "m.yaml")
    assert result.exit_code == 1
    assert "not supported on RouterOS" in result.output


def test_diff_in_sync():
    """ФВ-8: saved device configurations equal to the intended ones give exit code 0."""
    result = run("diff", DATA / "running", "-m", ROOT / "inventory", "-d", "core1", "-d", "dist1", "-d", "wan1")
    assert result.exit_code == 0
    assert result.output.splitlines() == ["core1: in sync", "dist1: in sync", "wan1: in sync"]


def test_diff_shows_difference(tmp_path):
    """ФВ-8, ФВ-12: a difference is shown as a unified diff; a missing file is reported."""
    text = (DATA / "running" / "wan1.cfg").read_text().replace("description br1", "description old")
    (tmp_path / "wan1.cfg").write_text(text)
    result = run("diff", tmp_path, "-m", ROOT / "inventory", "-d", "wan1", "-d", "srv1")
    assert result.exit_code == 1
    assert "wan1: +1 -1" in result.output
    assert "+interface eth2 > description br1" in result.output
    assert "srv1: no current configuration" in result.output
