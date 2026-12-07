"""Client of the secret store: AppRole login, role of the token, credentials in memory."""

from unittest.mock import Mock

import hvac
import paramiko
import pytest

from agnoknot.secrets import VaultUnavailable, login, read_credentials, revoke, role_of
from doubles import FakeVault, make_credentials, read_policies


@pytest.fixture(scope="module")
def creds():
    return make_credentials()


@pytest.fixture
def vault(creds):
    return FakeVault(creds)


def test_engineer_reads_the_automation_account(vault, creds, tmp_path):
    client = login("https://vault", vault.write_approle(tmp_path, "engineer"), vault.client)
    assert role_of(client) == "engineer"
    assert read_credentials(client) == creds


@pytest.mark.parametrize("role, allowed", [("engineer", True), ("scheduler", True), ("auditor", False)])
def test_policies_give_device_credentials_only_to_roles_that_connect(vault, tmp_path, role, allowed):
    """The auditor never connects to devices, so its policy denies the automation account."""
    client = login("https://vault", vault.write_approle(tmp_path, role), vault.client)
    assert role_of(client) == role
    if allowed:
        read_credentials(client)
    else:
        with pytest.raises(VaultUnavailable, match="permission denied"):
            read_credentials(client)


def test_engineer_and_scheduler_read_the_same_paths():
    policies = read_policies()
    assert policies["agnoknot-engineer"] == policies["agnoknot-scheduler"]
    assert policies["agnoknot-auditor"]["secret/data/lab/devices"] == {"deny"}


def test_unreachable_vault_stops_before_anything_else(vault, tmp_path):
    vault.up = False
    with pytest.raises(VaultUnavailable, match="ConnectionError"):
        login("https://vault", vault.write_approle(tmp_path, "engineer"), vault.client)


def test_wrong_secret_id_or_missing_files(vault, tmp_path):
    folder = vault.write_approle(tmp_path, "engineer")
    (folder / "secret_id").write_text("other")
    with pytest.raises(VaultUnavailable, match="invalid role or secret ID"):
        login("https://vault", folder, vault.client)
    with pytest.raises(VaultUnavailable, match="AppRole credentials"):
        login("https://vault", tmp_path / "missing", vault.client)


@pytest.mark.parametrize("policies", [["default"], ["agnoknot-engineer", "agnoknot-auditor"]])
def test_token_must_carry_exactly_one_role(policies):
    client = Mock()
    client.auth.token.lookup_self.return_value = {"data": {"policies": policies}}
    with pytest.raises(VaultUnavailable, match="exactly one"):
        role_of(client)


def test_secret_without_a_field(vault, tmp_path):
    del vault.data["lab/devices"]["ssh_public_key"]
    client = login("https://vault", vault.write_approle(tmp_path, "engineer"), vault.client)
    with pytest.raises(VaultUnavailable, match="ssh_public_key"):
        read_credentials(client)


def test_login_uses_the_approle_files_once(tmp_path):
    """Mock: the client is created for the Vault address and logs in once with the saved IDs."""
    (tmp_path / "role_id").write_text("rid\n")
    (tmp_path / "secret_id").write_text("sid\n")
    client = Mock(spec=hvac.Client)
    client.auth = Mock()
    factory = Mock(return_value=client)
    assert login("https://vault:8200", tmp_path, factory) is client
    factory.assert_called_once_with(url="https://vault:8200", timeout=5)
    client.auth.approle.login.assert_called_once_with(role_id="rid", secret_id="sid")


def test_token_is_revoked_and_a_failed_revoke_is_ignored(vault, tmp_path):
    client = login("https://vault", vault.write_approle(tmp_path, "scheduler"), vault.client)
    revoke(client)
    assert vault.tokens == {}
    with pytest.raises(VaultUnavailable):
        role_of(client)
    vault.up = False
    revoke(client)


def test_credentials_never_show_secrets(creds):
    text = f"{creds!r} {creds}"
    assert creds.password not in text and "PRIVATE KEY" not in text
    leaked = f"error: {creds.password} / {creds.private_key.splitlines()[1]}"
    assert creds.password not in creds.redact(leaked)
    assert creds.private_key.splitlines()[1] not in creds.redact(leaked)


def test_private_key_is_loaded_in_memory(creds):
    key = creds.pkey()
    assert isinstance(key, paramiko.PKey) and creds.public_key.split()[1] == key.get_base64()


def test_unsupported_private_key():
    from agnoknot.secrets import Credentials

    with pytest.raises(ValueError):
        Credentials("u", "p", "not a key", "ssh-rsa AAAA").pkey()


def test_plain_http_is_refused_before_login(vault, tmp_path):
    with pytest.raises(VaultUnavailable, match="over https"):
        login("http://vault", vault.write_approle(tmp_path, "engineer"), vault.client)
    assert vault.tokens == {}
