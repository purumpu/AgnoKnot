"""Test doubles shared by the tests; the docstring of each names its kind."""

from __future__ import annotations

import io
import re
from pathlib import Path
from types import SimpleNamespace

import hvac
import paramiko
import requests

from agnoknot.secrets import Credentials

POLICIES = Path(__file__).parent.parent / "lab" / "vault" / "policies"


def make_credentials() -> Credentials:
    """Credentials with a key pair generated for the test run; nothing is stored in the repository."""
    key = paramiko.RSAKey.generate(1024)
    text = io.StringIO()
    key.write_private_key(text)
    return Credentials("netops", "pw-" + key.get_base64()[-12:], text.getvalue(),
                       f"{key.get_name()} {key.get_base64()} netops")


def read_policies() -> dict[str, dict[str, set[str]]]:
    """Policies of lab/vault/policies as {name: {path: capabilities}}."""
    rule = re.compile(r'path\s+"([^"]+)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]', re.S)
    return {
        f.stem: {p: set(re.findall(r'"(\w+)"', caps)) for p, caps in rule.findall(f.read_text())}
        for f in POLICIES.glob("*.hcl")
    }


class SpyConnections:
    """Spy: stands in for netmiko.ConnectHandler, answers commands from a table and records every call.

    outputs maps (host, command) or command to the text returned; hosts in `down` refuse the connection.
    """

    def __init__(self, outputs: dict, down=()):
        self.outputs, self.down = outputs, set(down)
        self.opened: list[dict] = []
        self.sent: list[tuple[str, str]] = []

    def __call__(self, **params):
        self.opened.append(params)
        host = params["host"]
        if host in self.down:
            raise TimeoutError(f"connection to {host} timed out")
        spy = self

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def send_command(self, command, read_timeout=None, cmd_verify=True):
                spy.sent.append((host, command))
                return spy.outputs.get((host, command), spy.outputs.get(command, ""))

            send_command_timing = send_command

            def send_config_set(self, commands, config_mode_command="configure terminal"):
                spy.sent.append((host, config_mode_command))
                return "\n".join(self.send_command(c) for c in commands)

            def config_mode(self):
                spy.sent.append((host, "configure terminal"))

            def exit_config_mode(self):
                spy.sent.append((host, "end"))

            def save_config(self):
                spy.sent.append((host, "write memory"))

        return Session()


class FakeNetwork:
    """Fake: devices that keep a running configuration, take the target configuration under a revert
    timer, return to the copy on 'revert now' or when fire_timers() is called, and can fail connections.

    texts and targets map device names to configurations; accounts to the RouterOS account outputs,
    verbose to the outputs of RouterOS 'export verbose' commands.
    fail maps a device to the numbers of its connections (1, 2, ...) that are refused; reject lists
    devices that refuse the change, reject_confirm those that refuse to confirm it; stuck lists devices
    whose timer does not restore the copy.
    """

    REVERT = ("configure revert now", "/import file-name=", "sudo /usr/lib/frr/frr-reload.py --reload")
    CONFIRM = ("configure confirm", "kill ", "/system scheduler remove")
    PROTECT = ("/export terse file=", "vtysh -c 'show running-config' >")

    def __init__(self, model, texts: dict, targets: dict, accounts: dict | None = None):
        self.names = {str(d.management.ipv4.ip): n for n, d in model.devices.items()}
        self.platform = {n: d.platform for n, d in model.devices.items()}
        self.texts, self.targets, self.accounts = dict(texts), targets, accounts or {}
        self.verbose: dict[str, dict[str, str]] = {}  # device -> 'export verbose' command -> output
        self.before: dict[str, str] = {}
        self.pending: set[str] = set()
        self.fail: dict[str, set[int]] = {}
        self.reject: set[str] = set()
        self.reject_confirm: set[str] = set()
        self.stuck: set[str] = set()
        self.connections: dict[str, int] = {}
        self.sent: dict[str, list[str]] = {n: [] for n in model.devices}

    def fire_timers(self):
        for name in self.pending - self.stuck:
            self.texts[name] = self.before[name]
        self.pending.clear()

    def _protect(self, name):
        self.before[name] = self.texts[name]
        self.pending.add(name)

    INJECTED = {"ios": "% Invalid input detected at '^' marker.", "linux": "% Unknown command: agnoknot-injected-fault",
                "routeros": "bad command name agnoknot-injected-fault (line 1 column 2)"}

    def _change(self, name, sent=""):
        if name not in self.reject:
            self.texts[name] = self.targets[name]
        if "agnoknot-injected-fault" in sent:
            return self.INJECTED[self.platform[name]]
        return "% Invalid input detected at '^' marker." if name in self.reject else ""

    def __call__(self, **params):
        name = self.names[params["host"]]
        self.connections[name] = self.connections.get(name, 0) + 1
        if self.connections[name] in self.fail.get(name, ()):
            raise TimeoutError(f"connection to {params['host']} timed out")
        net, platform = self, self.platform[name]

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def send_command(self, command, read_timeout=None, cmd_verify=True):
                net.sent[name].append(command)
                if command in ("show running-config", "/export terse", "vtysh -c 'show running-config'"):
                    return net.texts[name]
                if command.endswith(" export verbose terse"):
                    return net.verbose.get(name, {}).get(command, "")
                if command in ("/user print terse", "/user ssh-keys print terse"):
                    return net.accounts.get(name, ["", ""])[command.startswith("/user ssh")]
                if command.startswith(net.REVERT):
                    net.pending.discard(name)
                    net.texts[name] = net.before.get(name, net.texts[name])
                elif command.startswith(net.CONFIRM):
                    if name in net.reject_confirm:
                        return "% Invalid input detected at '^' marker."
                    net.pending.discard(name)
                elif command.startswith(net.PROTECT):
                    net._protect(name)
                elif command.startswith("vtysh -c 'configure terminal'") or (
                        platform == "routeros" and name in net.pending and not command.startswith("/system scheduler")):
                    return net._change(name, command)
                return ""

            send_command_timing = send_command

            def send_config_set(self, commands, config_mode_command="configure terminal"):
                net.sent[name] += [config_mode_command, *commands]
                if "revert timer" in config_mode_command:
                    net._protect(name)
                    return net._change(name, "\n".join(commands))
                if commands[:1] == ["archive"]:
                    net.texts[name] += "archive\n " + "\n ".join(commands[1:-1]) + "\n"
                return ""

            def config_mode(self):
                net.sent[name].append("configure terminal")

            def exit_config_mode(self):
                net.sent[name].append("end")

            def save_config(self):
                net.sent[name].append("write memory")

        return Session()


class FakeVault:
    """Fake: Vault in memory with AppRole, token lookup and kv v2, enforcing the policies of the repository.

    client() stands in for hvac.Client; set up = False to make Vault unreachable.
    """

    def __init__(self, credentials: Credentials, roles=("engineer", "scheduler", "auditor")):
        self.policies = read_policies()
        self.data = {"lab/devices": {"username": credentials.username, "password": credentials.password,
                                     "ssh_private_key": credentials.private_key,
                                     "ssh_public_key": credentials.public_key}}
        self.roles = {r: (f"role-{r}", f"secret-{r}", [f"agnoknot-{r}"]) for r in roles}
        self.tokens: dict[str, list[str]] = {}
        self.up = True
        self.logins = 0

    def write_approle(self, folder: Path, role: str) -> Path:
        role_id, secret_id, _ = self.roles[role]
        (folder / role).mkdir(parents=True, exist_ok=True)
        (folder / role / "role_id").write_text(role_id + "\n")
        (folder / role / "secret_id").write_text(secret_id + "\n")
        return folder / role

    def _check_up(self):
        if not self.up:
            raise requests.exceptions.ConnectionError("connection refused")

    def _policies(self, token):
        if token not in self.tokens:
            raise hvac.exceptions.Forbidden("permission denied")
        return self.tokens[token]

    def client(self, url=None, timeout=None):
        vault, state = self, SimpleNamespace(token=None)

        def login(role_id, secret_id):
            vault._check_up()
            for rid, sid, policies in vault.roles.values():
                if (rid, sid) == (role_id, secret_id):
                    vault.logins += 1
                    state.token = f"token-{vault.logins}"
                    vault.tokens[state.token] = ["default", *policies]
                    return {"auth": {"client_token": state.token}}
            raise hvac.exceptions.InvalidRequest("invalid role or secret ID")

        def lookup_self():
            vault._check_up()
            return {"data": {"policies": vault._policies(state.token), "ttl": 900, "creation_ttl": 900}}

        def revoke_self():
            vault._check_up()
            vault.tokens.pop(state.token, None)

        def read_secret_version(path, mount_point, raise_on_deleted_version=True):
            vault._check_up()
            full = f"{mount_point}/data/{path}"
            caps = set().union(*(vault.policies.get(p, {}).get(full, set()) for p in vault._policies(state.token)))
            if "read" not in caps or "deny" in caps:
                raise hvac.exceptions.Forbidden("permission denied")
            return {"data": {"data": dict(vault.data[path])}}

        return SimpleNamespace(
            state=state,
            auth=SimpleNamespace(approle=SimpleNamespace(login=login),
                                 token=SimpleNamespace(lookup_self=lookup_self, revoke_self=revoke_self)),
            secrets=SimpleNamespace(kv=SimpleNamespace(v2=SimpleNamespace(read_secret_version=read_secret_version))),
        )
