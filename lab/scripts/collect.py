"""Save the running configuration of every lab device, logged in as netops with the key.

Runs inside the system container: python /opt/lab/collect.py /work/inventory /tmp/running
Writes <device>.cfg per device with secrets masked; prints one OK/FAIL line per device.
The private key of netops is read from the environment variable NETOPS_KEY and never printed.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

USER = "netops"
COMMAND = {"ios": "show running-config", "routeros": "/export terse",
           "linux": "vtysh -c 'show running-config'"}
KEY_HASH = re.compile(r"\b(key-hash \S+) \S+")


def mask(text: str) -> str:
    from agnoknot.drift.normalize import MASK, mask_secrets

    return "\n".join(KEY_HASH.sub(rf"\1 {MASK}", mask_secrets(line)) for line in text.splitlines()) + "\n"


def collect(dev, key_file: str, out: Path) -> str:
    from netmiko import ConnectHandler

    host = str(dev.management.ipv4.ip)
    params = dict(device_type=dev.management.netmiko, host=host, username=USER,
                  use_keys=True, key_file=key_file, allow_agent=False, fast_cli=False)
    try:
        with ConnectHandler(**params) as conn:
            text = conn.send_command(COMMAND[dev.platform], read_timeout=120)
    except Exception as exc:  # report every device, do not stop on the first one
        return f"FAIL {dev.name} {host}: {type(exc).__name__}: {exc}"
    if not text.strip():
        return f"FAIL {dev.name} {host}: empty output of '{COMMAND[dev.platform]}'"
    (out / f"{dev.name}.cfg").write_text(mask(text), encoding="utf-8")
    return f"OK   {dev.name} {host}: {len(text.splitlines())} lines of '{COMMAND[dev.platform]}'"


def main(argv: list[str]) -> int:
    from agnoknot.model import load_model

    if len(argv) != 2:
        print("usage: collect.py <inventory> <output directory>", file=sys.stderr)
        return 2
    if not os.environ.get("NETOPS_KEY"):
        print("missing environment variable: NETOPS_KEY", file=sys.stderr)
        return 2
    model = load_model(argv[0])
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "netops_key"
        key_file.write_text(os.environ["NETOPS_KEY"].strip() + "\n")
        key_file.chmod(0o600)
        devices = sorted(model.devices.values(), key=lambda d: d.name)
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda d: collect(d, str(key_file), out), devices))
    print("\n".join(results))
    return 1 if any(r.startswith("FAIL") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
