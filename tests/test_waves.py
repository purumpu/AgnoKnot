"""Deployment in waves: order, threshold, confirmation, rollback, lost devices; the commands deploy and rollback."""

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

import agnoknot.cli.__main__ as cli
from agnoknot.cli import journal
from agnoknot.deploy import device, revert, waves
from agnoknot.drift import report as r
from agnoknot.model import load_model, uncommitted
from agnoknot.secrets import public_key_info
from doubles import FakeNetwork, FakeVault, make_credentials

ROOT = Path(__file__).parent.parent
MODEL = load_model(ROOT / "inventory")
CREDS = make_credentials()
NAMES = sorted(MODEL.devices)
runner = CliRunner()


def target(name):
    return r.reference(MODEL, name, CREDS.public_key).replace("secret <from-vault>", "secret 9 $9$stored")


def drifted(name):
    """Target configuration with one manual change: a description, or an extra line on FRR."""
    text = target(name)
    if MODEL.devices[name].platform == "routeros":
        return text.replace("/system note set", "/system note set show-at-login=no note=x\n#", 1)
    if MODEL.devices[name].platform == "linux":
        return text + "ip route 10.99.0.0/16 10.0.10.1\n" if name == "srv1" else text + "ip route 10.99.0.0/16 172.16.0.1\n"
    return text.replace("banner motd ^CAuthorized access only^C", "banner motd ^Cold^C")


def network(changed=()):
    key = public_key_info(CREDS.public_key)
    accounts = ["0 name=netops group=full",
                f"0 user=netops key-type=rsa bits={key['bits']} fingerprint=SHA256:{key['sha256']}="]
    return FakeNetwork(MODEL, {n: drifted(n) if n in changed else target(n) for n in NAMES},
                       {n: target(n) for n in NAMES}, {n: accounts for n in NAMES})


@pytest.fixture
def fake(monkeypatch):
    """The network double, a stub post-check that passes, and timers that fire when the deployment waits."""
    holder = {}

    def make(changed=()):
        net = network(changed)
        holder["net"] = net
        monkeypatch.setattr("agnoknot.deploy.collect.ConnectHandler", net)
        return net

    monkeypatch.setattr(device, "postcheck", lambda model, dev, outputs, skip=(): [])
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: None)
    monkeypatch.setattr(waves, "sleep", lambda seconds: holder["net"].fire_timers())
    return make


def test_waves_follow_the_role_order():
    assert waves.split(MODEL, NAMES, 3) == [["srv1", "br1", "vpn1"], ["wan1", "dist1", "sw1"],
                                             ["sw2", "core1", "core2"]]
    assert waves.split(MODEL, ["core1", "srv1"], 5) == [["srv1", "core1"]]


@pytest.mark.parametrize("size", [1, 4, 9])
def test_pool_of_threads_is_as_large_as_the_wave(fake, monkeypatch, size):
    fake(changed=NAMES)
    pools = []

    def recording(model, devices, workers):
        pools.append(workers)
        return nornir(model, devices, workers)

    nornir = waves.nornir
    monkeypatch.setattr(waves, "nornir", recording)
    result = waves.deploy(MODEL, NAMES, CREDS, size=size)
    assert result.status == waves.DEPLOYED
    assert pools and set(pools) == {size}


def test_dry_run_changes_nothing(fake):
    net = fake(changed={"br1", "core1"})
    before = dict(net.texts)
    result = waves.deploy(MODEL, NAMES, CREDS, dry_run=True)
    assert result.status == waves.PLANNED and net.texts == before
    assert {n for n, run in result.devices.items() if run.status == waves.PLANNED_CHANGE} == {"br1", "core1"}
    assert "banner motd #Authorized access only#" in result.devices["core1"].plan.shown()


def test_deployment_brings_changed_devices_to_the_reference(fake):
    net = fake(changed={"br1", "srv1", "core1", "wan1"})
    result = waves.deploy(MODEL, NAMES, CREDS)
    assert result.status == waves.DEPLOYED
    assert net.texts == net.targets and net.pending == set()
    states = {n: run.status for n, run in result.devices.items()}
    assert states == {n: waves.CONFIRMED if n in {"br1", "srv1", "core1", "wan1"} else waves.UNCHANGED for n in NAMES}
    assert not any("revert timer" in c for c in net.sent["core2"])
    assert "configure terminal revert timer 5" in net.sent["core1"] and "configure confirm" in net.sent["core1"]
    assert len(result.durations["waves"]) == 3


def test_failed_device_is_rolled_back_under_the_threshold(fake):
    net = fake(changed={"br1", "srv1"})
    result = waves.deploy(MODEL, NAMES, CREDS, threshold=0.5, inject={"br1"})
    assert result.status == waves.PARTIAL
    assert result.devices["br1"].status == waves.ROLLED_BACK and result.devices["br1"].errors == ["injected fault"]
    assert result.devices["srv1"].status == waves.CONFIRMED
    assert net.texts["br1"] == drifted("br1") and net.texts["srv1"] == target("srv1")


@pytest.mark.parametrize("name", ["core1", "dist1", "srv1"])
def test_rejected_command_in_the_middle_of_the_change_rolls_the_device_back(fake, name):
    net = fake(changed={name})
    result = waves.deploy(MODEL, [name], CREDS, threshold=1.0, inject={f"{name}:command"})
    run = result.devices[name]
    assert run.status == waves.ROLLED_BACK and net.texts[name] == drifted(name)
    assert run.errors == [FakeNetwork.INJECTED[MODEL.devices[name].platform]]
    sent = "\n".join(net.sent[name])
    assert waves.BAD_COMMAND[MODEL.devices[name].platform] in sent and run.plan.commands[0] in sent
    assert all("agnoknot-injected-fault" not in c for c in run.plan.commands)


def test_lost_management_leaves_the_device_to_its_timer(fake, monkeypatch, tmp_path):
    """A marker asks the host to cut the link; the device is lost and checked against its copy after the timer."""
    net = fake(changed={"core1", "srv1"})
    monkeypatch.setattr(waves, "FAULT_MARKERS", tmp_path)
    monkeypatch.setattr(waves, "pause", lambda seconds: net.fail.setdefault("core1", set()).update({2, 3}))
    result = waves.deploy(MODEL, ["core1", "srv1"], CREDS, threshold=0.5, inject={"core1:mgmt"})
    assert 0 < int((tmp_path / "core1.mgmt").read_text()) <= 300
    assert result.devices["core1"].status == waves.ROLLED_BACK and net.texts["core1"] == drifted("core1")
    assert result.devices["srv1"].status == waves.CONFIRMED and result.status == waves.PARTIAL


def test_unknown_kind_of_fault_is_refused():
    with pytest.raises(ValueError, match="Unknown kind of fault in core1:power"):
        waves.deploy(MODEL, ["core1"], CREDS, inject={"core1:power"})


def test_threshold_exceeded_rolls_back_the_wave_and_stops(fake):
    net = fake(changed={"br1", "srv1", "core1"})
    result = waves.deploy(MODEL, NAMES, CREDS, threshold=0.2, inject={"br1"})
    assert result.status == waves.STOPPED
    assert result.devices["srv1"].status == waves.ROLLED_BACK and net.texts["srv1"] == drifted("srv1")
    assert result.devices["core1"].status == waves.NOT_STARTED and net.texts["core1"] == drifted("core1")
    assert len(result.durations["waves"]) == 1 and result.durations["rollback"] >= 0


def test_rollback_keeps_the_archive_added_before_the_timer(fake):
    net = fake(changed={"core1"})
    net.texts["core1"] = net.texts["core1"].replace("archive\n path unix:agnoknot\n maximum 5\n", "")
    result = waves.deploy(MODEL, ["core1"], CREDS, inject={"core1"})
    assert result.devices["core1"].status == waves.ROLLED_BACK
    assert "archive\n path unix:agnoknot\n maximum 5\n" in net.texts["core1"]


def test_rejected_change_fails_the_device(fake):
    net = fake(changed={"core1"})
    net.reject.add("core1")
    result = waves.deploy(MODEL, ["core1"], CREDS, threshold=1.0)
    assert result.devices["core1"].status == waves.ROLLED_BACK
    assert result.devices["core1"].errors == ["% Invalid input detected at '^' marker."]


def test_post_check_is_repeated_before_the_device_fails(fake, monkeypatch):
    net = fake(changed={"core1", "core2"})
    answers = {"core1": [["interface Ethernet0/1 is not up"], []], "core2": [["route x is not installed"]] * 4}
    monkeypatch.setattr(device, "postcheck", lambda model, dev, outputs, skip=(): answers[dev.name].pop(0)
                        if answers[dev.name] else [])
    pauses = []
    monkeypatch.setattr(waves, "pause", pauses.append)
    result = waves.deploy(MODEL, ["core1", "core2"], CREDS, threshold=1.0)
    assert result.devices["core1"].status == waves.CONFIRMED
    assert result.devices["core2"].status == waves.ROLLED_BACK
    assert result.devices["core2"].errors == ["route x is not installed"] and len(pauses) == 1 + 3


def test_checks_waiting_for_later_waves_are_made_after_the_last_wave(fake, monkeypatch):
    net = fake(changed={"srv1", "core1"})
    calls = []

    def check(model, dev, outputs, skip=()):
        calls.append((dev.name, set(skip)))
        return ["route 0.0.0.0/0 via 10.0.10.1 is not installed"] if dev.name == "srv1" and not skip else []

    monkeypatch.setattr(device, "postcheck", check)
    result = waves.deploy(MODEL, ["srv1", "core1"], CREDS, size=1)
    srv1, core1 = result.devices["srv1"], result.devices["core1"]
    assert calls[0] == ("srv1", {"interface eth1", "route 0.0.0.0/0 via 10.0.10.1"})
    assert srv1.status == core1.status == waves.CONFIRMED and result.status == waves.DEPLOYED
    assert srv1.final == ["route 0.0.0.0/0 via 10.0.10.1 is not installed"]
    assert "route 10.0.10.0/24 via 10.0.0.1" not in core1.skipped and core1.final == []
    assert srv1.summary()["skipped"] == {"interface eth1": "dist1", "route 0.0.0.0/0 via 10.0.10.1": "core1"}


def test_routeros_undo_carries_the_values_read_before_the_change(fake, monkeypatch):
    net = fake()
    dns = next(l for l in target("br1").splitlines() if l.startswith("/ip dns set"))
    net.texts["br1"] = net.texts["br1"].replace(dns + "\n", "")
    net.verbose["br1"] = {"/ip dns export verbose terse": '/ip dns set cache-size=2048KiB servers="" vrf=main'}
    uploads = {}
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: uploads.setdefault(name, text))
    result = waves.deploy(MODEL, ["br1"], CREDS, inject={"br1"})
    run = result.devices["br1"]
    assert run.status == waves.ROLLED_BACK and run.plan.warnings == []
    assert uploads[revert.UNDO].splitlines()[0].startswith("/ip dns set ")
    assert 'servers=""' in uploads[revert.UNDO] and "cache-size" not in uploads[revert.UNDO]


def test_failed_archive_or_backup_stops_the_device_before_any_change(fake, monkeypatch):
    net = fake(changed={"core1", "dist1"})
    net.texts["core1"] = net.texts["core1"].replace("archive\n path unix:agnoknot\n maximum 5\n", "")
    monkeypatch.setattr(revert, "prepare", lambda conn, p: ["% Invalid input"] if p.prepare else [])
    monkeypatch.setattr(revert, "protect", lambda conn, p, s: ["failure: not enough space"])
    result = waves.deploy(MODEL, ["core1", "dist1"], CREDS, threshold=1.0)
    assert result.devices["core1"].status == waves.FAILED and result.status == waves.PARTIAL
    assert result.devices["dist1"].status == waves.ROLLED_BACK and net.texts["dist1"] == drifted("dist1")
    assert not any(c.startswith("/system note") for c in net.sent["dist1"])


def test_export_with_the_prompt_inside_is_a_read_error_not_a_plan(fake):
    net = fake(changed={"dist1"})
    net.texts["dist1"] += "/system keymat-provider\n[netops@dist1] >\n"
    result = waves.deploy(MODEL, ["dist1"], CREDS, dry_run=True)
    run = result.devices["dist1"]
    assert run.plan is None and run.status == waves.UNREACHABLE
    assert run.errors == ["IncompleteOutput: '/export terse': the prompt of the device is inside the output"]


def test_device_unreachable_before_the_change(fake):
    net = fake(changed={"core1"})
    net.fail["core2"] = {1}
    result = waves.deploy(MODEL, ["core1", "core2"], CREDS, threshold=1.0)
    assert result.devices["core2"].status == waves.UNREACHABLE and result.status == waves.PARTIAL
    assert result.devices["core1"].status == waves.CONFIRMED


def test_unconfirmed_device_is_left_to_its_timer(fake):
    net = fake(changed={"core1"})
    net.reject_confirm.add("core1")
    result = waves.deploy(MODEL, ["core1"], CREDS)
    assert result.devices["core1"].status == waves.ROLLED_BACK and result.status == waves.PARTIAL
    assert result.devices["core1"].errors[0].startswith("confirm: % Invalid input")


def test_device_lost_after_the_change_is_restored_by_its_timer(fake):
    """Connections: 1 change, 2 post-check, 3 confirmation (lost), 4 check after the timer."""
    net = fake(changed={"dist1"})
    net.fail["dist1"] = {3}
    result = waves.deploy(MODEL, ["dist1"], CREDS)
    assert result.devices["dist1"].status == waves.ROLLED_BACK and result.status == waves.PARTIAL
    assert net.texts["dist1"] == drifted("dist1")


@pytest.mark.parametrize("fail, stuck", [({2, 3, 4}, False), ({3}, True)])
def test_device_not_restored_needs_intervention(fake, fail, stuck):
    net = fake(changed={"wan1"})
    net.fail["wan1"] = fail
    if stuck:
        net.stuck.add("wan1")
    result = waves.deploy(MODEL, ["wan1"], CREDS, threshold=1.0)
    assert result.devices["wan1"].status == waves.NEEDS_INTERVENTION and result.status == waves.PARTIAL
    assert result.intervention == ["wan1"]


def test_revert_that_does_not_restore_the_copy_needs_intervention(fake, monkeypatch):
    net = fake(changed={"core1"})
    lines = [f"+ logging host 10.9.9.{i}" for i in range(12)]
    monkeypatch.setattr(revert, "difference", lambda dev, before, now: lines)
    result = waves.deploy(MODEL, ["core1"], CREDS, inject={"core1"})
    run = result.devices["core1"]
    assert run.status == waves.NEEDS_INTERVENTION
    assert run.errors[-1].startswith("differs from the copy: + logging host 10.9.9.0; ")
    assert run.errors[-1].endswith("+ logging host 10.9.9.9; and 2 more")


def test_accounts_outside_the_model_are_removed_after_confirmation(fake):
    net = fake(changed={"core1"})
    net.texts["core1"] += "username admin privilege 15 secret 9 $9$x\n"
    result = waves.deploy(MODEL, ["core1"], CREDS)
    assert result.devices["core1"].status == waves.CONFIRMED
    sent = net.sent["core1"]
    assert sent.index("no username admin") > sent.index("configure confirm")


# Commands deploy and rollback.

def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture
def lab(fake, monkeypatch, tmp_path):
    vault = FakeVault(CREDS)
    monkeypatch.setattr("agnoknot.secrets.vault.CLIENT", vault.client)
    shutil.copytree(ROOT / "inventory", tmp_path / "inventory")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "Add model")

    def run(*args, role="engineer"):
        opts = ["-m", tmp_path / "inventory", "--vault", "https://vault",
                "--approle", vault.write_approle(tmp_path / "approle", role), "--journal", tmp_path / "journal.jsonl"]
        return runner.invoke(cli.app, [str(a) for a in (*args, *opts)])

    return fake, run, tmp_path, vault


def records(tmp):
    return journal.read(tmp / "journal.jsonl")


def test_deploy_command_records_waves_durations_and_base(lab):
    fake, run, tmp, vault = lab
    net = fake(changed={"core1"})
    dry = run("deploy", "--dry-run")
    assert dry.exit_code == 0 and "core1: planned" in dry.output and "    banner motd #Authorized" in dry.output
    assert records(tmp)[-1]["operation"] == "dry-run" and net.texts["core1"] == drifted("core1")
    result = run("deploy")
    assert result.exit_code == 0 and "Result: deployed" in result.output
    rec = records(tmp)[-1]
    assert (rec["operation"], rec["result"], rec["base"]) == ("deploy", "deployed", None)
    assert set(rec["durations"]) == {"t0", "waves", "rollback"} and rec["outcome"]["core1"]["status"] == "confirmed"
    again = run("deploy")
    assert again.exit_code == 0 and records(tmp)[-1]["base"] == rec["commit"]
    assert vault.tokens == {} and CREDS.password not in dry.output + result.output


@pytest.mark.parametrize("fails", [False, True])
def test_token_lives_until_the_last_wave_and_credentials_are_dropped(lab, monkeypatch, fails):
    """Revoked after the deployment, also when it fails; nothing keeps the credentials afterwards."""
    import gc
    import weakref

    fake, run, tmp, vault = lab
    fake(changed={"core1"})
    deploy, seen = waves.deploy, {}

    def watched(model, names, creds, *args):
        seen["tokens"], seen["creds"] = dict(vault.tokens), weakref.ref(creds)
        if fails:
            raise ValueError("core1 has no management address")
        return deploy(model, names, creds, *args)

    monkeypatch.setattr(waves, "deploy", watched)
    result = run("deploy")
    assert result.exit_code == (cli.USAGE if fails else cli.OK)
    assert len(seen["tokens"]) == 1 and vault.tokens == {}
    gc.collect()
    assert seen["creds"]() is None


def test_deploy_from_a_base_the_schema_rejects_checks_the_whole_model(lab):
    """The last deployed commit has a model of an older version: the change is checked in full, not refused."""
    fake, run, tmp, vault = lab
    net = fake(changed={"core1"})
    devices = tmp / "inventory" / "devices.yaml"
    text = devices.read_text()
    devices.write_text(text.replace("netmiko: cisco_ios,", "netmiko: cisco_ios, driver: old,", 1))
    git(tmp, "commit", "-q", "-am", "Model of an older version")
    old = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp, capture_output=True, text=True).stdout.strip()
    devices.write_text(text)
    git(tmp, "commit", "-q", "-am", "Current model")
    journal.append(tmp / "journal.jsonl", {"operation": "deploy", "result": "deployed", "commit": old})
    result = run("deploy")
    assert result.exit_code == 0, result.output
    assert f"warning: Model at {old[:7]} does not match the current schema; the change is checked in full" in result.output
    assert records(tmp)[-1]["base"] == old and net.texts["core1"] == target("core1")


def test_deploy_reports_skipped_checks_and_the_final_check(lab):
    fake, run, tmp, vault = lab
    fake(changed={"srv1"})
    result = run("deploy", "-d", "srv1")
    assert result.exit_code == 0
    assert "    skipped: route 0.0.0.0/0 via 10.0.10.1 (waits for core1)" in result.output
    assert "    final check: passed" in result.output
    outcome = records(tmp)[-1]["outcome"]["srv1"]
    assert outcome["final"] == [] and outcome["skipped"]["interface eth1"] == "dist1"


@pytest.mark.parametrize("changed, args, code", [
    ({"br1", "srv1"}, ["--threshold", "0.5", "--inject-fault", "br1"], cli.PARTIAL),
    ({"br1", "srv1"}, ["--threshold", "0.2", "--inject-fault", "br1"], cli.STOPPED),
    ({"br1", "srv1"}, ["--threshold", "0.5", "--inject-fault", "br1:command"], cli.PARTIAL),
    ({"br1"}, ["--inject-fault", "br1:power"], cli.USAGE),
    ({"br1"}, ["--inject-fault", "br9:command"], cli.USAGE),
])
def test_deploy_exit_codes(lab, changed, args, code):
    fake, run, tmp, vault = lab
    fake(changed=changed)
    result = run("deploy", *args)
    assert result.exit_code == code


def test_deploy_needs_intervention_exits_7(lab):
    fake, run, tmp, vault = lab
    net = fake(changed={"wan1"})
    net.fail["wan1"] = {3, 4}
    result = run("deploy", "-d", "wan1")
    assert result.exit_code == cli.INTERVENTION
    assert "Result: partially_deployed\nneeds intervention: wan1\n" in result.output
    assert records(tmp)[-1]["result"] == "partially_deployed" and records(tmp)[-1]["intervention"] == ["wan1"]


def test_deploy_refuses_uncommitted_model_and_rejected_change(lab, monkeypatch):
    fake, run, tmp, vault = lab
    net = fake(changed={"core1"})
    (tmp / "inventory" / "routes.yaml").write_text((tmp / "inventory" / "routes.yaml").read_text() + "\n# note\n")
    assert run("deploy").exit_code == cli.USAGE
    assert run("deploy", "--dry-run").exit_code == 0
    git(tmp, "commit", "-q", "-am", "Note")
    links = tmp / "inventory" / "links.yaml"
    links.write_text("links: []\n")
    git(tmp, "commit", "-q", "-am", "Remove links")
    result = run("deploy")
    assert result.exit_code == cli.REJECTED and "C1" in result.output
    assert records(tmp)[-1]["result"] == "rejected" and net.texts["core1"] == drifted("core1")
    assert run("deploy", "--inject-fault", "nope").exit_code == cli.USAGE


def test_deploy_reports_warnings_and_bad_bases(lab, monkeypatch):
    fake, run, tmp, vault = lab
    net = fake()
    net.texts["dist1"] += "/ip cloud set ddns-enabled=yes\n"
    dry = run("deploy", "--dry-run", "-d", "dist1")
    assert "warning: cannot undo '/ip cloud set ddns-enabled=yes'" in dry.output
    journal.append(tmp / "journal.jsonl", {"operation": "deploy", "result": "deployed", "commit": "0" * 40})
    assert run("deploy", "--dry-run").exit_code == cli.USAGE
    monkeypatch.setattr(waves, "deploy", lambda *a, **k: (_ for _ in ()).throw(ValueError("x has no management")))
    journal.append(tmp / "journal.jsonl", {"operation": "deploy", "result": "deployed",
                                           "commit": records(tmp)[0]["commit"]})
    assert run("deploy", "--dry-run").exit_code == cli.USAGE
    assert uncommitted(tmp.parent)


def test_deploy_needs_device_credentials(lab):
    fake, run, tmp, vault = lab
    net = fake()
    vault.policies["agnoknot-engineer"] = {}
    assert run("deploy").exit_code == cli.VAULT and net.connections == {}
    assert run("deploy", role="scheduler").exit_code == cli.DENIED


def test_rollback_command(lab):
    fake, run, tmp, vault = lab
    net = fake()
    result = run("rollback", "--device", "core1")
    assert result.exit_code == 0 and net.sent["core1"] == ["configure revert now"]
    assert records(tmp)[-1]["result"] == "rolled_back"
    net.fail["br1"] = {1}
    result = run("rollback", "--device", "br1")
    assert result.exit_code == cli.INTERVENTION and "still needs intervention" in result.output
    assert records(tmp)[-1]["result"] == "needs_intervention"
    assert run("rollback", "--device", "core1", role="auditor").exit_code == cli.DENIED
