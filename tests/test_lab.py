"""The containerlab topologies match the models they are described by."""

import importlib.util
import json
import os
import pwd
import re
import stat
import subprocess
from collections import Counter
from pathlib import Path

import pytest
import yaml

from agnoknot.model import load_model
from agnoknot.verify import preflight

ROOT = Path(__file__).parent.parent
LABS = [("agnoknot.clab.yml", "inventory"), ("agnoknot-scale.clab.yml", "inventory-scale")]


def lab_script(name: str):
    path = ROOT / "lab" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path if path.exists() else ROOT / "lab" / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def model_ifname(platform: str, clab_name: str) -> str:
    """Interface name in the model for a containerlab endpoint name."""
    if clab_name == "eth0":
        return {"ios": "Ethernet0/0", "routeros": "ether1", "linux": "eth0"}[platform]
    n = int(clab_name.removeprefix("eth"))
    if platform == "ios":
        return f"Ethernet{n // 4}/{n % 4}"
    if platform == "routeros":
        return f"ether{n + 1}"
    return clab_name


def load_lab(topology: str, inventory: str):
    clab = yaml.safe_load((ROOT / "lab" / topology).read_text())
    return clab, load_model(ROOT / inventory)


@pytest.mark.parametrize("topology, inventory", LABS)
def test_lab_nodes_match_model(topology, inventory):
    """Every device of the model is a lab node with the management address of the model."""
    clab, model = load_lab(topology, inventory)
    nodes, groups = clab["topology"]["nodes"], clab["topology"]["groups"]
    kinds = {"ios": "cisco_iol", "routeros": "mikrotik_chr", "linux": "linux"}
    for name, dev in model.devices.items():
        node = nodes[name]
        group = groups[node["group"]]
        assert node["mgmt-ipv4"] == str(dev.management.ipv4.ip), name
        assert dev.management.ipv4.network.with_prefixlen == clab["mgmt"]["ipv4-subnet"]
        assert group["kind"] == kinds[dev.platform], name
        assert group.get("type") == ("l2" if dev.platform == "ios" and dev.stp.mode != "none" else None), name
    assert "agnoknot" in nodes and set(nodes) - set(model.devices) <= {"vault", "agnoknot"}
    assert nodes["agnoknot"]["mgmt-ipv4"] in {str(a) for a in model.services["ntp"]}


@pytest.mark.parametrize("topology, inventory", LABS)
def test_lab_links_match_model(topology, inventory):
    """Lab links are the physical links of the model, with containerlab interface names."""
    clab, model = load_lab(topology, inventory)
    platform = {n: d.platform for n, d in model.devices.items()}
    lab_links = set()
    for link in clab["topology"]["links"]:
        ends = []
        for endpoint in link["endpoints"]:
            node, itf = endpoint.split(":")
            ends.append(f"{node}:{model_ifname(platform[node], itf)}")
        lab_links.add(frozenset(ends))
    assert lab_links == {frozenset((str(l.a), str(l.b))) for l in model.links}


@pytest.mark.parametrize("topology", [t for t, _ in LABS])
def test_lab_nodes_do_not_restart(topology):
    """After a host reboot no lab node starts by itself, outside the nftables isolation."""
    clab = yaml.safe_load((ROOT / "lab" / topology).read_text())["topology"]
    assert clab["defaults"]["restart-policy"] == "no"
    for item in [*clab["groups"].values(), *clab["nodes"].values()]:
        assert "restart-policy" not in item


def test_lab_check_stops_without_isolation(tmp_path):
    """lab-check fails at once if the nftables table is missing and does not touch the lab."""
    fake = tmp_path / "bin"
    fake.mkdir()
    for tool, body in [("nft", "exit 1"), ("docker", f"touch {tmp_path}/docker-called")]:
        (fake / tool).write_text(f"#!/bin/sh\n{body}\n")
        (fake / tool).chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"}
    run = subprocess.run(["make", "-s", "-C", str(ROOT), "lab-check", f"LOGS={tmp_path}/logs"],
                         env=env, capture_output=True, text=True)
    assert run.returncode != 0
    assert "FAIL nftables table inet agnoknot_lab is not loaded" in run.stdout
    assert not (tmp_path / "docker-called").exists()
    assert len(list((tmp_path / "logs").glob("check-*.log"))) == 1


@pytest.mark.parametrize("topology", [t for t, _ in LABS])
def test_lab_has_no_credentials(topology):
    """Credentials come only from LAB_SECRETS outside the repository."""
    text = (ROOT / "lab" / topology).read_text()
    assert not re.search(r"(?i)\bpassword\s*[:=]|\badmin\b", text)
    assert "${LAB_SECRETS}" in text


def test_ios_commands():
    """User netops gets a password and the key body split into IOS key-string lines."""
    body = "A" * 100
    lines = lab_script("provision").ios_commands("pw-placeholder", f"ssh-rsa {body} netops")
    assert lines[0] == "username netops privilege 15 secret pw-placeholder"
    assert lines[4:6] == ["A" * 72, "A" * 28]
    assert lines[-3:] == ["exit"] * 3


def test_routeros_commands():
    """User netops is created or updated and its key replaced, so provisioning can be repeated."""
    lines = lab_script("provision").routeros_commands("pw-placeholder", "ssh-rsa AAAA netops\n")
    assert 'password="pw-placeholder"' in lines[0] and "/user set" in lines[0]
    assert lines[1:] == ["/user ssh-keys remove [find user=netops]",
                         '/user ssh-keys add user=netops key="ssh-rsa AAAA netops"']


def test_collected_configuration_has_no_secrets():
    """Password hashes and key fingerprints are masked before a configuration is saved."""
    text = "username netops privilege 15 secret 9 $9$hash\n ip ssh pubkey-chain\n  key-hash ssh-rsa 0A1B netops\n"
    masked = lab_script("collect").mask(text)
    assert "$9$hash" not in masked and "0A1B" not in masked
    assert "key-hash ssh-rsa <masked> netops" in masked


def test_collect_writes_one_file_per_device(tmp_path, monkeypatch):
    """Every device gets <device>.cfg; a failed device is reported and makes the exit code 1."""
    collect = lab_script("collect")
    monkeypatch.setenv("NETOPS_KEY", "key-placeholder")

    def fake(dev, key_file, out):
        if dev.name == "br1":
            return "FAIL br1"
        (out / f"{dev.name}.cfg").write_text(collect.COMMAND[dev.platform])
        return f"OK   {dev.name}"

    monkeypatch.setattr(collect, "collect", fake)
    assert collect.main([str(ROOT / "inventory"), str(tmp_path / "running")]) == 1
    files = {p.stem for p in (tmp_path / "running").iterdir()}
    assert files == set(load_model(ROOT / "inventory").devices) - {"br1"}
    assert (tmp_path / "running" / "srv1.cfg").read_text() == "vtysh -c 'show running-config'"


@pytest.mark.parametrize("key_works, created, result", [
    (True, [], "nothing to do"),
    (False, ["core1"], "created"),
])
def test_provision_uses_the_initial_account_only_without_netops(monkeypatch, key_works, created, result):
    """A device where netops logs in with the key is skipped; otherwise netops is created first."""
    provision = lab_script("provision")
    dev = load_model(ROOT / "inventory").devices["core1"]
    calls, logins = [], []

    def login(dev, key_file):
        logins.append(dev.name)
        if not key_works and len(logins) == 1:
            raise OSError("authentication failed")

    monkeypatch.setattr(provision, "wait_for_ssh", lambda host: True)
    monkeypatch.setattr(provision, "login_with_key", login)
    monkeypatch.setattr(provision, "create_user", lambda dev, env: calls.append(dev.name))
    line = provision.provision(dev, {}, "key")
    assert line.startswith("OK") and result in line
    assert calls == created


class FakeVault:
    """Answers the three Vault endpoints used by vault_init.py."""

    def __init__(self, initialized: bool):
        self.initialized, self.sealed, self.calls = initialized, True, []

    def __call__(self, url, method="GET", body=None):
        endpoint = url.rsplit("/v1/", 1)[1]
        self.calls.append(endpoint)
        if endpoint == "sys/init":
            self.initialized = True
            return 200, {"keys": ["k-hex"], "keys_base64": ["k-b64"], "root_token": "t-placeholder"}
        if endpoint == "sys/unseal":
            self.sealed = body["key"] != "k-b64"
            return 200, {"sealed": self.sealed}
        return 200, {"initialized": self.initialized, "sealed": self.sealed}


def test_vault_is_initialized_once_and_unsealed(tmp_path, monkeypatch):
    """The first run saves the init response (mode 600) and unseals with keys_base64."""
    vault_init = lab_script("vault_init")
    fake = FakeVault(initialized=False)
    monkeypatch.setattr(vault_init, "call", fake)
    owner = pwd.getpwuid(os.getuid()).pw_name
    assert vault_init.main("http://vault", str(tmp_path), owner) == 0
    saved = tmp_path / "vault-init.json"
    assert json.loads(saved.read_text())["root_token"] == "t-placeholder"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert "sys/init" in fake.calls and not fake.sealed


def test_vault_rerun_uses_saved_keys(tmp_path, monkeypatch):
    """An initialized Vault is not initialized again; the saved key unseals it."""
    vault_init = lab_script("vault_init")
    (tmp_path / "vault-init.json").write_text(json.dumps({"keys_base64": ["k-b64"], "root_token": "t"}))
    fake = FakeVault(initialized=True)
    monkeypatch.setattr(vault_init, "call", fake)
    assert vault_init.main("http://vault", str(tmp_path)) == 0
    assert "sys/init" not in fake.calls and not fake.sealed


def test_vault_without_saved_keys_is_an_error(tmp_path, monkeypatch):
    """An initialized Vault without vault-init.json, or the reverse, stops with an error."""
    vault_init = lab_script("vault_init")
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=True))
    assert vault_init.main("http://vault", str(tmp_path)) == 1
    (tmp_path / "vault-init.json").write_text("{}")
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=False))
    assert vault_init.main("http://vault", str(tmp_path)) == 1


def test_scale_files_are_generated():
    """inventory-scale/ and the scale topology are exactly what lab/gen_scale.py produces."""
    gen = lab_script("gen_scale")
    for name, text in gen.model_files().items():
        assert (ROOT / "inventory-scale" / name).read_text() == text, name
    assert (ROOT / "lab" / "agnoknot-scale.clab.yml").read_text() == gen.clab_text()


def test_scale_model_is_admitted():
    """The scale model has 50 FRR and 2 IOL nodes and passes C1-C4 for every prefix."""
    model = load_model(ROOT / "inventory-scale")
    assert Counter(d.platform for d in model.devices.values()) == {"linux": 50, "ios": 2}
    report = preflight(model, full=True)
    assert report.valid, report.to_text()
