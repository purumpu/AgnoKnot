"""Drift audit: criticality of lines, expected keys and accounts, reports and the commands drift / report."""

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import agnoknot.cli.__main__ as cli
from agnoknot.cli import journal
from agnoknot.deploy.collect import ACCOUNTS, RUNNING
from agnoknot.drift import compare
from agnoknot.drift import report as r
from agnoknot.drift.classify import CRITICAL, MINOR, SIGNIFICANT, classify
from agnoknot.drift.compare import compare_lines
from agnoknot.drift.normalize import routeros_accounts
from agnoknot.model import head_commit, load_model
from agnoknot.secrets import public_key_info
from doubles import FakeVault, SpyConnections, make_credentials
from helpers import model_data, router

ROOT = Path(__file__).parent.parent
MODEL = load_model(ROOT / "inventory")
CREDS = make_credentials()
OTHER = make_credentials()
runner = CliRunner()


def users_output(*names, disabled=()):
    return "\n".join(f"{i} {'X ' if n in disabled else ''}name={n} group=full inactivity-timeout=10m "
                     f"inactivity-policy=none address= last-logged-in=2026-12-04 12:37:1{i}"
                     for i, n in enumerate(names))


def keys_output(public_key, user="netops"):
    key = public_key_info(public_key)
    return (f"0 user={user} key-type={key['type']} bits={key['bits']} info={user} "
            f"fingerprint=SHA256:{key['sha256']}=")


def in_sync_accounts(public_key=CREDS.public_key):
    return [users_output("netops"), keys_output(public_key)]


def audit(name, running=None, accounts=None):
    running = r.reference(MODEL, name, CREDS.public_key) if running is None else running
    return r.audit(MODEL, name, running, in_sync_accounts() if accounts is None else accounts, CREDS.public_key)


@pytest.mark.parametrize("name", ["core1", "sw1", "dist1", "br1", "wan1"])
def test_device_matching_the_reference_has_no_drift(name):
    result = audit(name)
    assert result.findings == [] and result.delta == 0 and result.level is None


def test_expected_key_hash_is_sha256_of_the_vault_key():
    """key-hash is compared, not masked: the reference carries SHA-256 of the key blob in upper-case hex."""
    text = r.reference(MODEL, "core1", CREDS.public_key)
    assert f"key-hash ssh-rsa {public_key_info(CREDS.public_key)['sha256_hex']}" in text


def test_replaced_key_on_ios_is_critical():
    other = r.reference(MODEL, "core1", OTHER.public_key)
    found = {(f.side, f.level) for f in audit("core1", running=other).findings}
    assert found == {("+", CRITICAL), ("-", CRITICAL)}


def test_replaced_key_and_extra_user_on_routeros_are_critical():
    result = audit("dist1", accounts=[users_output("admin", "netops"), keys_output(OTHER.public_key)])
    assert {(f.side, f.section, f.level) for f in result.findings} == {
        ("+", "/user", CRITICAL), ("+", "/user ssh-keys", CRITICAL), ("-", "/user ssh-keys", CRITICAL)}
    assert result.level == CRITICAL


def test_removed_key_on_routeros_is_drift():
    result = audit("dist1", accounts=[users_output("netops"), ""])
    assert [(f.side, f.section) for f in result.findings] == [("-", "/user ssh-keys")]


def test_routeros_accounts_keep_only_stable_fields():
    """Login time, timeouts and comments are dropped; the fingerprint loses its base64 padding."""
    users = ("0 comment=system default user name=admin group=full inactivity-timeout=10m inactivity-policy=none "
             "address= last-logged-in=2026-12-04 12:37:16\n"
             "\n1 X name=guest group=read address=10.0.0.0/8 last-logged-in=never")
    keys = "0 user=netops key-type=rsa bits=3072 info=netops fingerprint=SHA256:abc+def="
    assert routeros_accounts(users, keys) == [
        "/user add address=10.0.0.0/8 disabled=yes group=read name=guest",
        "/user add group=full name=admin",
        "/user ssh-keys add bits=3072 fingerprint=SHA256:abc+def key-type=rsa user=netops",
    ]


@pytest.mark.parametrize("platform, line, level", [
    ("ios", "username admin privilege 15 secret <masked>", CRITICAL),
    ("ios", "line vty 0 4 > transport input telnet ssh", CRITICAL),
    ("ios", "ip http server", CRITICAL),
    ("ios", "snmp-server community <masked> RO", CRITICAL),
    ("ios", "logging host 10.0.0.9", CRITICAL),
    ("ios", "interface Ethernet0/1 > ip address 10.0.0.9 255.255.255.0", SIGNIFICANT),
    ("ios", "interface Ethernet0/1 > shutdown", SIGNIFICANT),
    ("ios", "hostname other", SIGNIFICANT),
    ("ios", "something unknown", SIGNIFICANT),
    ("ios", "interface Ethernet0/1 > description temporary", MINOR),
    ("ios", "banner motd ^Chello^C", MINOR),
    ("routeros", "/ip service set telnet disabled=no", CRITICAL),
    ("routeros", "/system logging add action=memory topics=info", CRITICAL),
    ("routeros", "/ip route add dst-address=0.0.0.0/0 gateway=10.0.0.9", SIGNIFICANT),
    ("routeros", "/system note set note=hello", MINOR),
    ("routeros", "/interface ethernet set [ find default-name=ether2 ] comment=temporary", MINOR),
    ("linux", "log syslog informational", CRITICAL),
    ("linux", "ip route 10.9.0.0/16 10.0.0.1", SIGNIFICANT),
    ("linux", "interface eth1 > description temporary", MINOR),
])
def test_lines_are_classified_by_platform_rules(platform, line, level):
    assert [f.level for f in classify(compare_lines([line], []), platform)] == [level]


def test_comment_change_on_routeros_is_minor():
    old = "/interface ethernet set [ find default-name=ether2 ] comment=sw1 mtu=1500"
    new = "/interface ethernet set [ find default-name=ether2 ] comment=other mtu=1500"
    assert {f.level for f in classify(compare_lines([new], [old]), "routeros")} == {MINOR}
    mtu = "/interface ethernet set [ find default-name=ether2 ] comment=sw1 mtu=9000"
    assert {f.level for f in classify(compare_lines([mtu], [old]), "routeros")} == {SIGNIFICANT}


def test_unused_port_brought_up_is_critical():
    """A profile port outside the model is shut down by the reference; up on the device it is critical."""
    running = r.reference(MODEL, "sw1", CREDS.public_key).replace(
        " description unused\n shutdown\n", " description unused\n", 1)
    assert {(f.side, f.line, f.level) for f in audit("sw1", running=running).findings} == {
        ("-", "interface Ethernet1/1 > shutdown", CRITICAL)}
    shut = "/interface ethernet set [ find default-name=ether7 ] comment=unused disabled=yes"
    up = "/interface ethernet set [ find default-name=ether7 ] comment=unused"
    assert {f.level for f in classify(compare_lines([up], [shut]), "routeros", {"ether7"})} == {CRITICAL}
    assert {f.level for f in classify(compare_lines([], [shut]), "routeros", {"ether7"})} == {CRITICAL}
    renamed = "/interface ethernet set [ find default-name=ether7 ] comment=spare disabled=yes"
    assert {f.level for f in classify(compare_lines([renamed], [shut]), "routeros", {"ether7"})} == {MINOR}


def report_of(*devices):
    return r.new_report(list(devices), "engineer", "c" * 40)


def drifted(level):
    return r.DeviceDrift("x", "ios", 10, [r.Finding("+", "l", "l", level)])


@pytest.mark.parametrize("devices, code, result", [
    ([], 0, "none"),
    ([drifted(MINOR)], 10, MINOR),
    ([drifted(MINOR), drifted(SIGNIFICANT)], 11, SIGNIFICANT),
    ([drifted(CRITICAL), drifted(MINOR)], 12, CRITICAL),
    ([drifted(CRITICAL), r.DeviceDrift("y", "ios", error="timed out")], 13, "incomplete"),
])
def test_exit_code_is_the_highest_class_and_incomplete_outranks_it(devices, code, result):
    rep = report_of(*devices)
    assert (rep.exit_code, rep.result) == (code, result)


def test_network_delta_is_over_all_audited_lines():
    a = r.DeviceDrift("a", "ios", 10, [r.Finding("+", "l", "l", MINOR)] * 2)
    b = r.DeviceDrift("b", "ios", 30)
    rep = report_of(a, b, r.DeviceDrift("c", "ios", error="down"))
    assert a.delta == pytest.approx(0.2) and rep.delta == pytest.approx(2 / 40)


def test_reports_are_saved_and_read_back(tmp_path):
    first = report_of(drifted(CRITICAL), r.DeviceDrift("y", "linux", error="down"))
    second = report_of(drifted(MINOR))
    second.id = first.id
    r.save(first, tmp_path)
    r.save(second, tmp_path)
    assert second.id == f"{first.id}-2"
    back = r.load(tmp_path, first.id)
    assert back.to_dict() == first.to_dict() and back.to_text() == first.to_text()
    assert [x.id for x in r.saved(tmp_path)] == [first.id, second.id]
    assert r.saved(tmp_path / "none") == []


def test_unknown_or_damaged_reports(tmp_path):
    with pytest.raises(r.ReportError, match="not a report id"):
        r.load(tmp_path, "../journal")
    with pytest.raises(r.ReportError, match="no report"):
        r.load(tmp_path, "20261204-120000")
    (tmp_path / "20261204-120000.json").write_text("{}")
    with pytest.raises(r.ReportError, match="damaged"):
        r.load(tmp_path, "20261204-120000")


def test_offline_diff_still_masks_key_hash():
    """Saved configurations have masked fingerprints, so diff on files keeps comparing presence only."""
    text = r.reference(MODEL, "core1", CREDS.public_key)
    assert compare(text, r.reference(MODEL, "core1", OTHER.public_key), "ios", "core1", "Ethernet0/0").in_sync


# Commands drift and report: Vault and the devices are replaced by doubles.

def device_outputs(changes=None):
    """Answers of every device in sync with the model, with optional text replacements per device."""
    outputs = {}
    for name, dev in MODEL.devices.items():
        host = str(dev.management.ipv4.ip)
        text = r.reference(MODEL, name, CREDS.public_key)
        for old, new in (changes or {}).get(name, []):
            text = text.replace(old, new)
        outputs[(host, RUNNING[dev.platform])] = text
        for command, answer in zip(ACCOUNTS.get(dev.platform, []), in_sync_accounts()):
            outputs[(host, command)] = answer
    return outputs


@pytest.fixture
def lab(monkeypatch, tmp_path):
    vault = FakeVault(CREDS)
    monkeypatch.setattr("agnoknot.secrets.vault.CLIENT", vault.client)

    def connections(outputs, down=()):
        spy = SpyConnections(outputs, down)
        monkeypatch.setattr("agnoknot.deploy.collect.ConnectHandler", spy)
        return spy

    def run(role, *args):
        opts = ["--vault", "https://vault", "--approle", vault.write_approle(tmp_path / "approle", role),
                "--journal", tmp_path / "journal.jsonl"]
        if args[0] != "journal":
            opts += ["--reports", tmp_path / "reports"]
        return runner.invoke(cli.app, [str(a) for a in (*args, *opts)])

    return vault, connections, run, tmp_path


@pytest.mark.parametrize("role", ["engineer", "scheduler"])
def test_drift_in_sync_exits_0_and_records_the_report(lab, role):
    vault, connections, run, tmp = lab
    spy = connections(device_outputs())
    result = run(role, "drift", "-m", ROOT / "inventory")
    assert result.exit_code == 0, result.output
    assert "Drift report" in result.output and "core1: in sync" in result.output
    record = journal.read(tmp / "journal.jsonl")[-1]
    assert (record["operation"], record["role"], record["result"]) == ("drift", role, "none")
    assert (tmp / "reports" / f"{record['report']}.json").exists()
    assert len(record["commit"]) == 40 and len(spy.opened) == len(MODEL.devices)
    assert vault.tokens == {} and CREDS.password not in result.output


@pytest.mark.parametrize("fails", [False, True])
def test_drift_token_lives_until_the_report_is_saved_and_credentials_are_dropped(lab, monkeypatch, fails):
    """Revoked at the end of the audit, also when it fails; nothing keeps the credentials afterwards."""
    import gc
    import weakref

    from agnoknot.deploy import collect
    from agnoknot.drift import report as drift_report

    vault, connections, run, tmp = lab
    connections(device_outputs())
    fetch, save, seen = collect.fetch, drift_report.save, {}

    def watched_fetch(model, names, creds, **kwargs):
        seen["creds"] = weakref.ref(creds)
        if fails:
            raise ValueError("core1 has no management address")
        return fetch(model, names, creds, **kwargs)

    def watched_save(rep, directory):
        seen["tokens_at_save"] = len(vault.tokens)
        return save(rep, directory)

    monkeypatch.setattr(collect, "fetch", watched_fetch)
    monkeypatch.setattr(drift_report, "save", watched_save)
    result = run("engineer", "drift", "-m", ROOT / "inventory")
    assert result.exit_code == (cli.USAGE if fails else 0)
    assert seen.get("tokens_at_save") == (None if fails else 1) and vault.tokens == {}
    gc.collect()
    assert seen["creds"]() is None


def test_drift_reports_the_highest_class_as_json(lab):
    vault, connections, run, tmp = lab
    connections(device_outputs({"core1": [(" description core2\n", " description temporary\n")],
                                "wan1": [("ip route 10.0.50.0/24 172.16.0.6\n", "")]}))
    result = run("engineer", "drift", "-m", ROOT / "inventory", "--json")
    assert result.exit_code == 11
    data = json.loads(result.output)
    levels = {d["device"]: d["level"] for d in data["devices"]}
    assert levels["core1"] == MINOR and levels["wan1"] == SIGNIFICANT and data["result"] == SIGNIFICANT


def test_drift_with_an_unreachable_device_is_incomplete(lab):
    vault, connections, run, tmp = lab
    connections(device_outputs({"core1": [("username netops", "username admin privilege 15 secret 0 x\nusername netops")]}),
                down={"10.255.0.11"})
    result = run("engineer", "drift", "-m", ROOT / "inventory", "-d", "core1", "-d", "sw1")
    assert result.exit_code == 13 and "core1: not audited: TimeoutError" in result.output


def test_drift_without_vault_contacts_no_device(lab):
    vault, connections, run, tmp = lab
    spy = connections(device_outputs())
    vault.up = False
    assert run("engineer", "drift").exit_code == cli.VAULT and spy.opened == []
    vault.up = True
    vault.policies["agnoknot-engineer"] = {}
    result = run("engineer", "drift", "-m", ROOT / "inventory")
    assert result.exit_code == cli.VAULT and "no device was contacted" in result.output and spy.opened == []
    record = journal.read(tmp / "journal.jsonl")[-1]
    assert (record["role"], record["result"]) == ("engineer", "vault_unavailable") and vault.tokens == {}


def test_drift_needs_management_addresses(lab):
    """A model outside Git is audited without a commit; a device without management cannot be reached."""
    vault, connections, run, tmp = lab
    spy = connections({})
    data = model_data([router("r1", {"eth1": "10.0.0.1/30"})], [], vlans=())
    (tmp / "model.yaml").write_text(yaml.safe_dump(data))
    assert head_commit(tmp / "model.yaml") is None
    result = run("engineer", "drift", "-m", tmp / "model.yaml")
    assert result.exit_code == cli.USAGE and "r1 has no management address" in result.output
    assert spy.opened == [] and vault.tokens == {}


def test_drift_refused_to_auditor_and_on_unknown_device(lab):
    vault, connections, run, tmp = lab
    spy = connections(device_outputs())
    assert run("auditor", "drift").exit_code == cli.DENIED
    assert run("engineer", "drift", "-m", ROOT / "inventory", "-d", "nope").exit_code == cli.USAGE
    assert spy.opened == [] and vault.tokens == {}


def test_auditor_reads_reports_without_devices(lab):
    vault, connections, run, tmp = lab
    connections(device_outputs({"sw1": [(" description core1\n", " description other\n")]}))
    assert run("scheduler", "drift", "-m", ROOT / "inventory", "-d", "sw1").exit_code == 10
    spy = connections({})
    report_id = journal.read(tmp / "journal.jsonl")[-1]["report"]
    listed = run("auditor", "report", "list")
    assert listed.exit_code == 0 and f"{report_id} " in listed.output and "result=minor" in listed.output
    shown = run("auditor", "report", "show", report_id)
    assert shown.exit_code == 0 and "+ minor       interface Ethernet0/1 > description other" in shown.output
    assert json.loads(run("auditor", "report", "show", report_id, "--json").output)["id"] == report_id
    assert run("auditor", "report", "show", "20000101-000000").exit_code == cli.USAGE
    assert spy.opened == [] and vault.tokens == {}
    assert f"report={report_id}" in run("auditor", "journal", "show").output
    (tmp / "reports" / "20000101-000000.json").write_text("not json")
    assert run("auditor", "report", "list").exit_code == cli.USAGE


def test_platform_without_own_rules_has_only_the_rule_of_ports():
    shut = "interface eth7 > shutdown"
    found = classify(compare_lines(["set system login user x", "interface eth1 > description y"], [shut]),
                     "newos", {"eth7"})
    assert {(f.line, f.level) for f in found} == {("set system login user x", SIGNIFICANT),
                                                  ("interface eth1 > description y", SIGNIFICANT),
                                                  (shut, CRITICAL)}
