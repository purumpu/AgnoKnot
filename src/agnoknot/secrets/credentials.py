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


def public_key_info(public_key: str) -> dict:
    """Facts the devices show about an OpenSSH public key.

    type and bits as RouterOS prints them; SHA-256 of the key blob in base64 without padding
    (RouterOS, OpenSSH) and in upper-case hex (IOS key-hash).
    """
    kind, data = public_key.split()[:2]
    blob = base64.b64decode(data)
    digest = hashlib.sha256(blob).digest()
    return {"type": kind.removeprefix("ssh-").split("-")[0],
            "bits": paramiko.PKey.from_type_string(kind, blob).get_bits(),
            "sha256": base64.b64encode(digest).decode().rstrip("="),
            "sha256_hex": digest.hex().upper()}
