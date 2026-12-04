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
            return {"data": {"policies": vault._policies(state.token), "ttl": 900}}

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
