"""Credentials of the automation account; they live only in memory and never reach output or logs."""

from __future__ import annotations

import base64
import hashlib
import io
from dataclasses import dataclass

import paramiko

HIDDEN = "<hidden>"


@dataclass(frozen=True, repr=False)
class Credentials:
    username: str
    password: str
    private_key: str
    public_key: str

    def __repr__(self) -> str:
        return f"Credentials(username={self.username!r}, password={HIDDEN}, private_key={HIDDEN})"

    def pkey(self) -> paramiko.PKey:
        """The private key as a paramiko object, without a key file on disk."""
        for kind in (paramiko.RSAKey, paramiko.ECDSAKey, paramiko.Ed25519Key):
            try:
                return kind.from_private_key(io.StringIO(self.private_key))
            except paramiko.SSHException:
                continue
        raise ValueError("unsupported private key type")

    def redact(self, text: str) -> str:
        """Replace every secret value, and every line of the private key, in text."""
        values = [self.password, self.private_key.strip(), *self.private_key.strip().splitlines()]
        for value in sorted({v for v in values if len(v) >= 4}, key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return text


def key_fingerprints(public_key: str) -> dict[str, str]:
    """Fingerprints of an OpenSSH public key: MD5 in upper-case hex and SHA-256 in base64."""
    blob = base64.b64decode(public_key.split()[1])
    return {"md5": hashlib.md5(blob).hexdigest().upper(),
            "sha256": base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")}
