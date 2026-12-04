"""Client of the secret store (HashiCorp Vault)."""

from agnoknot.secrets.credentials import Credentials
from agnoknot.secrets.vault import VaultUnavailable, login, read_credentials, revoke, role_of

__all__ = ["Credentials", "VaultUnavailable", "login", "read_credentials", "revoke", "role_of"]
