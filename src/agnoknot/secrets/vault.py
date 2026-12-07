"""Vault client: AppRole login, role of the token, credentials of the automation account."""

from __future__ import annotations

from pathlib import Path

import hvac
import requests

from agnoknot.secrets.credentials import Credentials

MOUNT = "secret"
DEVICES = "lab/devices"
POLICY_PREFIX = "agnoknot-"
CLIENT = hvac.Client  # the tests put a fake Vault here


class VaultUnavailable(Exception):
    """Vault does not answer, refuses the login or denies access; nothing may reach the devices."""


def _guard(what: str, action):
    try:
        return action()
    except (hvac.exceptions.VaultError, requests.exceptions.RequestException) as exc:
        raise VaultUnavailable(f"{what}: {type(exc).__name__}: {exc}".rstrip(": ")) from None


def login(addr: str, approle_dir: str | Path, make_client=None) -> hvac.Client:
    """Log in with role_id and secret_id from approle_dir; the token lives only in the client.

    Only https is accepted; the certificate is verified by the CA in VAULT_CACERT or the system store.
    """
    make_client = make_client or CLIENT
    if not addr.startswith("https://"):
        raise VaultUnavailable(f"Vault must be reached over https, not {addr}")
    folder = Path(approle_dir)
    try:
        role_id = (folder / "role_id").read_text().strip()
        secret_id = (folder / "secret_id").read_text().strip()
    except OSError as exc:
        raise VaultUnavailable(f"AppRole credentials in {folder}: {exc.strerror}") from None
    client = make_client(url=addr, timeout=5)
    _guard(f"AppRole login at {addr}", lambda: client.auth.approle.login(role_id=role_id, secret_id=secret_id))
    return client


def role_of(client: hvac.Client) -> str:
    """The role named by the only agnoknot-<role> policy of the token."""
    data = _guard("token lookup", client.auth.token.lookup_self)["data"]
    roles = [p.removeprefix(POLICY_PREFIX) for p in data.get("policies", []) if p.startswith(POLICY_PREFIX)]
    if len(roles) != 1:
        raise VaultUnavailable(f"the token must carry exactly one {POLICY_PREFIX}<role> policy, found {len(roles)}")
    return roles[0]


def read_credentials(client: hvac.Client) -> Credentials:
    """Credentials of the automation account, kept in memory only."""
    response = _guard(f"reading {MOUNT}/{DEVICES}", lambda: client.secrets.kv.v2.read_secret_version(
        path=DEVICES, mount_point=MOUNT, raise_on_deleted_version=True))
    data = response["data"]["data"]
    try:
        return Credentials(data["username"], data["password"], data["ssh_private_key"], data["ssh_public_key"])
    except KeyError as exc:
        raise VaultUnavailable(f"{MOUNT}/{DEVICES} has no field {exc.args[0]}") from None


def revoke(client: hvac.Client) -> None:
    """Revoke the token at the end of an operation; a failure here is not an error of the operation."""
    try:
        client.auth.token.revoke_self()
    except (hvac.exceptions.VaultError, requests.exceptions.RequestException):
        pass
