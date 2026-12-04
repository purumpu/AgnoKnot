"""Read from every lab device as the automation account; credentials come only from Vault.

Runs inside the system container:
  python /opt/lab/collect.py /work/inventory DIR                      running configurations to DIR/<device>.cfg
  python /opt/lab/collect.py /work/inventory --command CMD [--device D]...   output of a read-only command
Vault is VAULT_ADDR, the AppRole of the caller is AGNOKNOT_APPROLE (default /run/approle/engineer).
Secrets are masked in every output; the token is revoked at the end. Exit code 3: Vault unavailable.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

DEFAULT_VAULT = "http://10.255.0.5:8200"
DEFAULT_APPROLE = "/run/approle/engineer"


def mask(text: str, key_hash: bool = True) -> str:
    from agnoknot.drift.normalize import mask_secrets

    return "\n".join(mask_secrets(line, key_hash) for line in text.splitlines()) + "\n"


def main(argv: list[str], make_client=None) -> int:
    import hvac

    from agnoknot.deploy import collect
    from agnoknot.model import load_model
    from agnoknot.secrets import VaultUnavailable, key_fingerprints, login, read_credentials, revoke

    parser = argparse.ArgumentParser(prog="collect.py")
    parser.add_argument("inventory")
    parser.add_argument("output", nargs="?", help="directory for <device>.cfg")
    parser.add_argument("--command", help="read-only command to run instead of saving configurations")
    parser.add_argument("--device", action="append", help="only these devices")
    args = parser.parse_args(argv)
    if (args.output is None) == (args.command is None):
        parser.error("give either an output directory or --command")
    model = load_model(args.inventory)
    unknown = set(args.device or ()) - set(model.devices)
    if unknown:
        parser.error(f"unknown devices: {', '.join(sorted(unknown))}")
    devices = sorted(args.device or model.devices)

    try:
        client = login(os.environ.get("VAULT_ADDR", DEFAULT_VAULT), os.environ.get("AGNOKNOT_APPROLE", DEFAULT_APPROLE),
                       make_client or hvac.Client)
        try:
            creds = read_credentials(client)
        except VaultUnavailable:
            revoke(client)
            raise
    except VaultUnavailable as exc:
        print(f"FAIL vault: {exc}; no device was contacted")
        return 3
    try:
        results = collect.fetch(model, devices, creds, args.command)
    finally:
        revoke(client)

    if args.command:
        prints = key_fingerprints(creds.public_key)
        print(f"# public key of {creds.username}: MD5 {prints['md5']}, SHA256 {prints['sha256']}")
        for r in results:
            print(f"### {r.device} {r.host}: {args.command}")
            print(creds.redact(mask(r.text, key_hash=False)).rstrip() if r.ok else f"FAIL {r.error}")
    else:
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        for r in results:
            if r.ok:
                (out / f"{r.device}.cfg").write_text(creds.redact(mask(r.text)), encoding="utf-8")
                print(f"OK   {r.device} {r.host}: {len(r.text.splitlines())} lines")
            else:
                print(f"FAIL {r.device} {r.host}: {r.error}")
    return 1 if any(not r.ok for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
