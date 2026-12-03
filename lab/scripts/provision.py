"""Create the automation user netops on every lab device and store its credentials in Vault.

Runs inside the system container: python /opt/lab/provision.py /work/inventory [--no-vault]
A device where netops already logs in with the key is skipped. Otherwise IOS and RouterOS are reached
with the initial account of the images; FRR images get netops at boot from mounted files, so for them
only the login is checked. Afterwards every device is logged into as netops with the key. Secrets are read from the environment and never printed:
  LAB_INIT_USER, LAB_INIT_PASSWORD   initial account of IOL and CHR
  NETOPS_PASSWORD, NETOPS_KEY        password and private key of netops (public key: NETOPS_PUBKEY)
  VAULT_ADDR, VAULT_TOKEN            Vault server and token allowed to write secret/lab/devices
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

USER = "netops"
VAULT_PATH = "lab/devices"
BOOT_TIMEOUT = 900
CHECK_COMMAND = {"ios": "show version | include Version", "routeros": "/system resource print",
                 "linux": "vtysh -c 'show version'"}


def ios_commands(password: str, pubkey: str) -> list[str]:
    """Configuration lines that create netops with a password and an SSH key on IOS."""
    body = pubkey.split()[1]
    chunks = [body[i:i + 72] for i in range(0, len(body), 72)]
    return [
        f"username {USER} privilege 15 secret {password}",
        "ip ssh pubkey-chain",
        f"username {USER}",
        "key-string",
        *chunks,
        "exit",
        "exit",
        "exit",
    ]


def routeros_commands(password: str, pubkey: str) -> list[str]:
    """Commands that create or update netops with a password and an SSH key on RouterOS 7."""
    return [
        f':if ([:len [/user find name={USER}]] = 0) do={{/user add name={USER} group=full password="{password}"}}'
        f' else={{/user set [find name={USER}] group=full password="{password}"}}',
        f"/user ssh-keys remove [find user={USER}]",
        f'/user ssh-keys add user={USER} key="{pubkey.strip()}"',
    ]


def wait_for_ssh(host: str, timeout: float = BOOT_TIMEOUT) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, 22), timeout=5) as s:
                if s.recv(64).startswith(b"SSH-"):
                    return True
        except OSError:
            pass
        time.sleep(10)
    return False


def create_user(dev, env: dict[str, str]) -> None:
    from netmiko import ConnectHandler

    params = dict(device_type=dev.management.netmiko, host=str(dev.management.ipv4.ip),
                  username=env["LAB_INIT_USER"], password=env["LAB_INIT_PASSWORD"], fast_cli=False)
    with ConnectHandler(**params) as conn:
        if dev.platform == "ios":
            conn.send_config_set(ios_commands(env["NETOPS_PASSWORD"], env["NETOPS_PUBKEY"]))
            conn.save_config()
        else:
            for command in routeros_commands(env["NETOPS_PASSWORD"], env["NETOPS_PUBKEY"]):
                conn.send_command(command, cmd_verify=False)


def login_with_key(dev, key_file: str) -> None:
    from netmiko import ConnectHandler

    params = dict(device_type=dev.management.netmiko, host=str(dev.management.ipv4.ip), username=USER,
                  use_keys=True, key_file=key_file, allow_agent=False, fast_cli=False)
    with ConnectHandler(**params) as conn:
        if not conn.send_command(CHECK_COMMAND[dev.platform]).strip():
            raise RuntimeError("empty output")


def provision(dev, env: dict[str, str], key_file: str) -> str:
    """Log in as netops with the key; only if that fails, create netops through the initial account.

    After the first deployment the initial account is gone, so a device where netops already
    logs in is left alone.
    """
    host = str(dev.management.ipv4.ip)
    if not wait_for_ssh(host):
        return f"FAIL {dev.name} {host}: no SSH after {BOOT_TIMEOUT} s"
    try:
        login_with_key(dev, key_file)
        return f"OK   {dev.name} {host}: {USER} logs in with the key, nothing to do"
    except Exception:  # not provisioned yet: go on with the initial account
        pass
    try:
        if dev.platform in ("ios", "routeros"):
            create_user(dev, env)
        login_with_key(dev, key_file)
    except Exception as exc:  # report every device, do not stop on the first one
        return f"FAIL {dev.name} {host}: {type(exc).__name__}: {exc}"
    return f"OK   {dev.name} {host}: {USER} created, logs in with the key"


def store_in_vault(env: dict[str, str]) -> None:
    import hvac

    client = hvac.Client(url=env["VAULT_ADDR"], token=env["VAULT_TOKEN"])
    if "secret/" not in client.sys.list_mounted_secrets_engines():
        client.sys.enable_secrets_engine("kv", path="secret", options={"version": "2"})
    client.secrets.kv.v2.create_or_update_secret(
        path=VAULT_PATH, mount_point="secret",
        secret={"username": USER, "password": env["NETOPS_PASSWORD"],
                "ssh_private_key": env["NETOPS_KEY"], "ssh_public_key": env["NETOPS_PUBKEY"]})


def main(argv: list[str]) -> int:
    from agnoknot.model import load_model

    use_vault = "--no-vault" not in argv
    args = [a for a in argv if not a.startswith("--")]
    model = load_model(args[0] if args else "/work/inventory")
    needed = ["LAB_INIT_USER", "LAB_INIT_PASSWORD", "NETOPS_PASSWORD", "NETOPS_KEY", "NETOPS_PUBKEY"]
    needed += ["VAULT_ADDR", "VAULT_TOKEN"] if use_vault else []
    missing = [n for n in needed if not os.environ.get(n)]
    if missing:
        print(f"missing environment variables: {', '.join(missing)}", file=sys.stderr)
        return 2
    env = {n: os.environ[n] for n in needed}

    with tempfile.TemporaryDirectory() as tmp:
        key_file = Path(tmp) / "netops_key"
        key_file.write_text(env["NETOPS_KEY"].strip() + "\n")
        key_file.chmod(0o600)
        devices = sorted(model.devices.values(), key=lambda d: d.name)
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda d: provision(d, env, str(key_file)), devices))
    print("\n".join(results))
    failed = sum(r.startswith("FAIL") for r in results)

    if use_vault:
        try:
            store_in_vault(env)
            print(f"OK   vault: credentials of {USER} stored in secret/{VAULT_PATH}")
        except Exception as exc:
            print(f"FAIL vault: {type(exc).__name__}", file=sys.stderr)
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
