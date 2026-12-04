"""Client of the secret store (HashiCorp Vault)."""

from agnoknot.secrets.credentials import Credentials, key_fingerprints
from agnoknot.secrets.vault import VaultUnavailable, login, read_credentials, revoke, role_of

__all__ = ["Credentials", "VaultUnavailable", "key_fingerprints", "login", "read_credentials", "revoke", "role_of"]
