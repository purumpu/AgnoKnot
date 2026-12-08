"""The containerlab topologies match the models they are described by."""

import importlib.util
import json
import os
import pwd
import re
import stat
import subprocess
from collections import Counter
from ipaddress import IPv4Interface
from pathlib import Path

import pytest
import yaml

from agnoknot.model import load_model
from agnoknot.verify import preflight

ROOT = Path(__file__).parent.parent
LABS = [("agnoknot.clab.yml", "inventory"), ("agnoknot-scale.clab.yml", "inventory-scale")]
UNMANAGED = {"lan1"}  # stub nodes of the lab that are not devices of the model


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
    assert "agnoknot" in nodes and set(nodes) - set(model.devices) <= {"vault", "agnoknot"} | UNMANAGED
    assert nodes["agnoknot"]["mgmt-ipv4"] in {str(a) for a in model.services["ntp"]}


def lab_endpoints(clab, model) -> list[list[str]]:
    """Ends of every lab link as device:interface; interfaces of managed devices use model names."""
    platform = {n: d.platform for n, d in model.devices.items()}
    links = []
    for link in clab["topology"]["links"]:
        ends = []
        for endpoint in link["endpoints"]:
            node, itf = endpoint.split(":")
            ends.append(f"{node}:{model_ifname(platform[node], itf)}" if node in platform else endpoint)
        links.append(ends)
    return links


@pytest.mark.parametrize("topology, inventory", LABS)
def test_lab_links_match_model(topology, inventory):
    """Lab links are the physical links of the model, with containerlab interface names;
    links to unmanaged stub nodes are not part of the model."""
    clab, model = load_lab(topology, inventory)
    lab_links = {frozenset(ends) for ends in lab_endpoints(clab, model)
                 if not any(e.split(":")[0] in UNMANAGED for e in ends)}
    assert lab_links == {frozenset((str(l.a), str(l.b))) for l in model.links}


@pytest.mark.parametrize("topology, inventory", LABS)
def test_chr_and_frr_ports_exist_in_lab(topology, inventory):
    """CHR and FRR nodes get only the ports of their links, so every model port of them is a link end."""
    clab, model = load_lab(topology, inventory)
    ends = {e for link in lab_endpoints(clab, model) for e in link}
    for dev in model.devices.values():
        if dev.platform in ("routeros", "linux"):
            for itf in dev.interfaces.values():
                if itf.mode != "svi":
                    assert f"{dev.name}:{itf.name}" in ends


def test_branch_lan_stub():
    """lan1 holds an address of br1 ether3, routes through br1 and is reached only by its link."""
    clab, model = load_lab("agnoknot.clab.yml", "inventory")
    node = clab["topology"]["nodes"]["lan1"]
    gateway = model.devices["br1"].interfaces["ether3"].ipv4
    address = IPv4Interface(re.search(r"ip address add (\S+) dev eth1", " ".join(node["exec"])).group(1))
    assert address.network == gateway.network and address.ip != gateway.ip
    assert f"ip route replace default via {gateway.ip} dev eth1" in node["exec"]
    assert ["br1:eth2", "lan1:eth1"] in [link["endpoints"] for link in clab["topology"]["links"]]
    assert "group" not in node and node["image"].startswith("${FRR_IMAGE")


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


@pytest.mark.parametrize("internet, code", [(False, 0), (True, 1)])
def test_stub_node_gets_isolation_checks_only(monkeypatch, capsys, internet, code):
    """In a stub node only isolation is checked: internet, external names and host services."""
    check = lab_script("check")
    monkeypatch.setattr(check, "ping", lambda address: internet)
    monkeypatch.setattr(check, "resolves", lambda name: False)
    monkeypatch.setattr(check, "tcp_open", lambda host, port, timeout=3: False)
    assert check.main(["--isolation-only", "--node", "lan1", "--host", "10.255.0.1"]) == code
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 8 and all(line.split(" ", 1)[1].startswith("lan1: ") for line in out[:-1])
    assert "host service 10.255.0.1:22 is not reachable" in out[3]
    assert not any("SSH" in line or "Vault" in line for line in out)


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
    """Password hashes are always masked; the public key fingerprint only when it is not asked for."""
    text = "username netops privilege 15 secret 9 $9$hash\n ip ssh pubkey-chain\n  key-hash ssh-rsa 0A1B netops\n"
    collect = lab_script("collect")
    masked = collect.mask(text)
    assert "$9$hash" not in masked and "0A1B" not in masked
    assert "key-hash ssh-rsa <masked> netops" in masked
    shown = collect.mask(text, key_hash=False)
    assert "$9$hash" not in shown and "key-hash ssh-rsa 0A1B netops" in shown


@pytest.fixture
def lab_vault(tmp_path, monkeypatch):
    from doubles import FakeVault, make_credentials

    vault = FakeVault(make_credentials())
    monkeypatch.setattr("agnoknot.secrets.vault.CLIENT", vault.client)
    monkeypatch.setenv("AGNOKNOT_APPROLE", str(vault.write_approle(tmp_path / "approle", "engineer")))
    return vault


def fake_fetch(collect_module, calls):
    from agnoknot.deploy.collect import Fetched

    def fetch(model, devices, creds, command=None):
        calls.append((devices, command, creds.username))
        return [Fetched(d, "h", error="TimeoutError") if d == "br1" else
                Fetched(d, "h", text=f"{command or d} secret 9 $9$hash\n") for d in devices]
    return fetch


def test_collect_writes_one_file_per_device(tmp_path, monkeypatch, lab_vault, capsys):
    """Credentials come from Vault; every device gets <device>.cfg; a failed device makes the exit code 1."""
    import agnoknot.deploy.collect as deploy_collect

    calls = []
    monkeypatch.setattr(deploy_collect, "fetch", fake_fetch(deploy_collect, calls))
    collect = lab_script("collect")
    assert collect.main([str(ROOT / "inventory"), str(tmp_path / "running")]) == 1
    files = {p.stem for p in (tmp_path / "running").iterdir()}
    assert files == set(load_model(ROOT / "inventory").devices) - {"br1"}
    assert (tmp_path / "running" / "srv1.cfg").read_text() == "srv1 secret <masked>\n"
    assert "FAIL br1 h: TimeoutError" in capsys.readouterr().out
    assert calls[0][2] == "netops" and lab_vault.tokens == {}


def test_show_runs_one_command_on_chosen_devices(monkeypatch, lab_vault, capsys):
    import agnoknot.deploy.collect as deploy_collect

    calls = []
    monkeypatch.setattr(deploy_collect, "fetch", fake_fetch(deploy_collect, calls))
    collect = lab_script("collect")
    args = [str(ROOT / "inventory"), "--device", "core1", "--command", "show file systems"]
    assert collect.main(args) == 0
    out = capsys.readouterr().out
    assert calls == [(["core1"], "show file systems", "netops")]
    assert "# public key of netops: rsa 1024, SHA256 " in out and "### core1 h: show file systems" in out
    assert "$9$hash" not in out


def test_show_prints_empty_output_as_empty(monkeypatch, lab_vault, capsys):
    import agnoknot.deploy.collect as deploy_collect

    monkeypatch.setattr(deploy_collect, "fetch", lambda model, devices, creds, command=None:
                        [deploy_collect.Fetched(d, "h", text="") for d in devices])
    args = [str(ROOT / "inventory"), "--device", "br1", "--command", "/system scheduler print terse"]
    assert lab_script("collect").main(args) == 0
    assert capsys.readouterr().out.endswith("### br1 h: /system scheduler print terse\n(empty)\n")


def test_collect_stops_before_devices_without_vault(tmp_path, monkeypatch, lab_vault, capsys):
    import agnoknot.deploy.collect as deploy_collect

    calls = []
    monkeypatch.setattr(deploy_collect, "fetch", fake_fetch(deploy_collect, calls))
    collect = lab_script("collect")
    lab_vault.up = False
    assert collect.main([str(ROOT / "inventory"), str(tmp_path)]) == 3
    lab_vault.up = True
    monkeypatch.setenv("AGNOKNOT_APPROLE", str(lab_vault.write_approle(tmp_path / "approle", "auditor")))
    assert collect.main([str(ROOT / "inventory"), str(tmp_path)]) == 3
    assert calls == [] and "no device was contacted" in capsys.readouterr().out
    assert lab_vault.tokens == {}


@pytest.mark.parametrize("args", [[], ["out", "--command", "x"], ["--device", "nope", "--command", "x"]])
def test_collect_arguments(args):
    with pytest.raises(SystemExit):
        lab_script("collect").main([str(ROOT / "inventory"), *args])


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
    """Fake: the Vault HTTP endpoints used by vault_init.py, with mounts, policies and AppRole roles."""

    def __init__(self, initialized: bool):
        self.initialized, self.sealed, self.calls = initialized, True, []
        self.mounts, self.auth, self.policies, self.roles, self.audit = {}, {}, {}, {}, {}
        self.secret_ids: set[str] = set()

    def __call__(self, url, method="GET", body=None, token=None):
        endpoint = url.rsplit("/v1/", 1)[1]
        self.calls.append(endpoint)
        if endpoint == "sys/init":
            self.initialized = True
            return 200, {"keys": ["k-hex"], "keys_base64": ["k-b64"], "root_token": "t-placeholder"}
        if endpoint == "sys/unseal":
            self.sealed = body["key"] != "k-b64"
            return 200, {"sealed": self.sealed}
        if endpoint in ("sys/seal-status", "sys/health"):
            return 200, {"initialized": self.initialized, "sealed": self.sealed}
        if token != "t-placeholder":
            return 403, {"errors": ["permission denied"]}
        kind, _, name = endpoint.partition("/")
        if endpoint in ("sys/mounts", "sys/auth", "sys/audit"):
            return 200, {"data": {"sys/mounts": self.mounts, "sys/auth": self.auth, "sys/audit": self.audit}[endpoint]}
        if endpoint.startswith("sys/audit/"):
            self.audit[endpoint.removeprefix("sys/audit/") + "/"] = body
        if endpoint.startswith("sys/mounts/"):
            self.mounts[endpoint.removeprefix("sys/mounts/") + "/"] = body
        elif endpoint.startswith("sys/auth/"):
            self.auth[endpoint.removeprefix("sys/auth/") + "/"] = body
        elif endpoint.startswith("sys/policies/acl/"):
            self.policies[endpoint.rsplit("/", 1)[1]] = body["policy"]
        elif endpoint.endswith("/role-id"):
            return 200, {"data": {"role_id": "rid-" + endpoint.split("/")[3]}}
        elif endpoint.endswith("/secret-id/lookup"):
            return (200, {"data": {}}) if body["secret_id"] in self.secret_ids else (204, {})
        elif endpoint.endswith("/secret-id"):
            sid = f"sid-{len(self.secret_ids)}"
            self.secret_ids.add(sid)
            return 200, {"data": {"secret_id": sid}}
        elif endpoint.startswith("auth/approle/role/"):
            self.roles[endpoint.rsplit("/", 1)[1]] = body
        return 204, {}


@pytest.fixture(scope="module")
def lab_secrets(tmp_path_factory):
    """Credentials of the lab made by lab/scripts/secrets.sh in a temporary directory."""
    folder = tmp_path_factory.mktemp("secrets") / "lab"
    folder.mkdir(mode=0o700)
    (folder / "lab.env").write_text("LAB_INIT_USER=x\nLAB_INIT_PASSWORD=y\n")
    subprocess.run(["bash", str(ROOT / "lab" / "scripts" / "secrets.sh"), str(folder)], check=True,
                   capture_output=True)
    return folder


@pytest.fixture
def ca(tmp_path, lab_secrets):
    """The lab CA in tmp_path, where vault_init looks for it."""
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "ca.crt").write_bytes((lab_secrets / "tls" / "ca.crt").read_bytes())


def test_secrets_script_makes_the_lab_ca_and_the_vault_certificate(lab_secrets):
    tls = lab_secrets / "tls"
    subprocess.run(["openssl", "verify", "-CAfile", tls / "ca.crt", tls / "vault.crt"], check=True, capture_output=True)
    names = subprocess.run(["openssl", "x509", "-in", tls / "vault.crt", "-noout", "-ext", "subjectAltName"],
                           check=True, capture_output=True, text=True).stdout
    assert "IP Address:10.255.0.5" in names and "IP Address:10.255.1.5" in names
    assert {f.name: stat.S_IMODE(f.stat().st_mode) for f in tls.iterdir()} == dict.fromkeys(
        ["ca.key", "ca.crt", "vault.key", "vault.crt"], 0o600)
    before = (tls / "vault.crt").read_bytes()
    subprocess.run(["bash", str(ROOT / "lab" / "scripts" / "secrets.sh"), str(lab_secrets)], check=True,
                   capture_output=True)
    assert (tls / "vault.crt").read_bytes() == before


@pytest.mark.parametrize("topology, address", [("agnoknot.clab.yml", "10.255.0.5"),
                                                ("agnoknot-scale.clab.yml", "10.255.1.5")])
def test_vault_is_reached_only_over_tls(topology, address):
    """The listener has a certificate; every client uses https and the lab CA; both labs share the storage."""
    config = (ROOT / "lab" / "vault" / "config.hcl").read_text()
    assert "tls_disable" not in config and 'tls_cert_file = "/vault/tls/vault.crt"' in config
    nodes = yaml.safe_load((ROOT / "lab" / topology).read_text())["topology"]["nodes"]
    assert nodes["vault"]["mgmt-ipv4"] == address
    assert "${LAB_SECRETS}/tls/vault.key:/vault/tls/vault.key:ro" in nodes["vault"]["binds"]
    assert "${LAB_SECRETS}/vault-data:/vault/file" in nodes["vault"]["binds"]
    system = nodes["agnoknot"]
    assert system["env"]["VAULT_ADDR"] == f"https://{address}:8200"
    assert f"${{LAB_SECRETS}}/tls/ca.crt:{system['env']['VAULT_CACERT']}:ro" in system["binds"]
    assert {"${LAB_SECRETS}/approle:/run/approle:ro", "..:/work/repo:ro", "logs:/work/logs"} <= set(system["binds"])
    assert "VAULT_ADDR := https://" in (ROOT / "Makefile").read_text()
    assert "http://" not in config + (ROOT / "lab" / "scripts" / "collect.py").read_text()


def tls_server(cert: Path, key: Path) -> int:
    """A one-connection TLS server on 127.0.0.1; returns its port."""
    import socket
    import ssl
    import threading

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        with listener:
            conn, _ = listener.accept()
            try:
                with context.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def test_lab_check_verifies_the_certificate_of_vault(lab_secrets, tmp_path):
    """Passes only for a certificate of the lab CA that names the address."""
    check, tls = lab_script("check"), lab_secrets / "tls"
    key = tmp_path / "local.key"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key],
                   check=True, capture_output=True)
    request = subprocess.run(["openssl", "req", "-new", "-key", key, "-subj", "/CN=local"], check=True,
                             capture_output=True).stdout
    (tmp_path / "ext").write_text("subjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "x509", "-req", "-CA", tls / "ca.crt", "-CAkey", tls / "ca.key", "-set_serial", "7",
                    "-extfile", tmp_path / "ext", "-out", tmp_path / "local.crt"], input=request, check=True,
                   capture_output=True)
    assert check.tls_verified("127.0.0.1", tls_server(tmp_path / "local.crt", key), str(tls / "ca.crt")) == ""
    mismatch = check.tls_verified("127.0.0.1", tls_server(tls / "vault.crt", tls / "vault.key"), str(tls / "ca.crt"))
    assert "match" in mismatch
    other = tmp_path / "other.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=other",
                    "-keyout", tmp_path / "other.key", "-out", other], check=True, capture_output=True)
    assert "certificate verify failed" in check.tls_verified(
        "127.0.0.1", tls_server(tmp_path / "local.crt", key), str(other))


def test_vault_init_refuses_plain_http_and_a_missing_ca(tmp_path, monkeypatch, capsys):
    vault_init = lab_script("vault_init")
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=False))
    assert vault_init.main("http://vault", str(tmp_path)) == 1
    assert vault_init.main("https://vault", str(tmp_path)) == 1
    assert "over https" in capsys.readouterr().err


def test_vault_init_verifies_vault_by_the_lab_ca(tmp_path, ca, monkeypatch):
    vault_init = lab_script("vault_init")
    seen = []

    def urlopen(request, timeout, context):
        seen.append(context)
        raise OSError("no Vault here")

    monkeypatch.setattr(vault_init.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(vault_init.time, "sleep", lambda s: None)
    assert vault_init.main("https://vault", str(tmp_path)) == 1
    context = seen[0]
    assert context.verify_mode == vault_init.ssl.CERT_REQUIRED and context.check_hostname
    assert [c["subject"] for c in context.get_ca_certs()] == [((("commonName", "AgnoKnot lab CA"),),)]


def test_vault_is_initialized_once_and_unsealed(tmp_path, ca, monkeypatch):
    """The first run saves the init response (mode 600) and unseals with keys_base64."""
    vault_init = lab_script("vault_init")
    fake = FakeVault(initialized=False)
    monkeypatch.setattr(vault_init, "call", fake)
    owner = pwd.getpwuid(os.getuid()).pw_name
    assert vault_init.main("https://vault", str(tmp_path), owner) == 0
    saved = tmp_path / "vault-init.json"
    assert json.loads(saved.read_text())["root_token"] == "t-placeholder"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert "sys/init" in fake.calls and not fake.sealed


def test_vault_rerun_uses_saved_keys(tmp_path, ca, monkeypatch):
    """An initialized Vault is not initialized again; the saved key unseals it."""
    vault_init = lab_script("vault_init")
    (tmp_path / "vault-init.json").write_text(json.dumps({"keys_base64": ["k-b64"], "root_token": "t-placeholder"}))
    fake = FakeVault(initialized=True)
    monkeypatch.setattr(vault_init, "call", fake)
    assert vault_init.main("https://vault", str(tmp_path)) == 0
    assert "sys/init" not in fake.calls and not fake.sealed


def test_vault_access_is_set_up_with_approle(tmp_path, ca, monkeypatch):
    """kv v2, AppRole, the policy files and one role per actor; IDs saved with mode 600, tokens live 15 min."""
    vault_init = lab_script("vault_init")
    fake = FakeVault(initialized=False)
    monkeypatch.setattr(vault_init, "call", fake)
    assert vault_init.main("https://vault", str(tmp_path)) == 0
    assert fake.mounts["secret/"] == {"type": "kv", "options": {"version": "2"}}
    assert fake.auth["approle/"] == {"type": "approle"}
    assert set(fake.policies) == {"agnoknot-engineer", "agnoknot-scheduler", "agnoknot-auditor"}
    assert set(fake.roles) == {"engineer", "scheduler", "auditor"}
    for role, body in fake.roles.items():
        assert body["token_policies"] == [f"agnoknot-{role}"]
        assert body["token_ttl"] == body["token_max_ttl"] == "15m"
        folder = tmp_path / "approle" / role
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        for name in ("role_id", "secret_id"):
            assert stat.S_IMODE((folder / name).stat().st_mode) == 0o600
    assert (tmp_path / "approle" / "auditor" / "role_id").read_text() == "rid-auditor"


def test_vault_audit_log_is_enabled_once_in_the_vault_storage(tmp_path, ca, monkeypatch):
    vault_init = lab_script("vault_init")
    fake = FakeVault(initialized=False)
    monkeypatch.setattr(vault_init, "call", fake)
    assert vault_init.main("https://vault", str(tmp_path)) == 0
    assert fake.audit == {"file/": {"type": "file", "options": {"file_path": "/vault/file/audit.log"}}}
    assert vault_init.main("https://vault", str(tmp_path)) == 0
    assert fake.calls.count("sys/audit/file") == 1


def test_vault_setup_keeps_a_valid_secret_id(tmp_path, ca, monkeypatch):
    """A second run reuses a valid secret_id and replaces one that Vault no longer knows."""
    vault_init = lab_script("vault_init")
    fake = FakeVault(initialized=False)
    monkeypatch.setattr(vault_init, "call", fake)
    vault_init.main("https://vault", str(tmp_path))
    engineer, auditor = (tmp_path / "approle" / r / "secret_id" for r in ("engineer", "auditor"))
    kept = engineer.read_text()
    auditor.write_text("unknown")
    assert vault_init.main("https://vault", str(tmp_path)) == 0
    assert engineer.read_text() == kept and auditor.read_text() not in ("unknown", kept)


def test_vault_setup_reports_refused_calls(tmp_path, ca, monkeypatch):
    vault_init = lab_script("vault_init")
    (tmp_path / "vault-init.json").write_text(json.dumps({"keys_base64": ["k-b64"], "root_token": "other"}))
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=True))
    assert vault_init.main("https://vault", str(tmp_path)) == 1


def test_vault_without_saved_keys_is_an_error(tmp_path, ca, monkeypatch):
    """An initialized Vault without vault-init.json, or the reverse, stops with an error."""
    vault_init = lab_script("vault_init")
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=True))
    assert vault_init.main("https://vault", str(tmp_path)) == 1
    (tmp_path / "vault-init.json").write_text("{}")
    monkeypatch.setattr(vault_init, "call", FakeVault(initialized=False))
    assert vault_init.main("https://vault", str(tmp_path)) == 1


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
