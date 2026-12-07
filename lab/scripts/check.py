"""Isolation and reachability check of the lab.

In the system container:  python /opt/lab/check.py /work/inventory [--vault 10.255.0.5]
--vault: TLS of Vault on port 8200, its certificate verified by the CA in VAULT_CACERT.
In an unmanaged node:     python3 /opt/lab/check.py --isolation-only --node lan1 --host 10.255.0.1
The second form checks only isolation: no model, no SSH, no Vault; --host is the address of the host
on the management network. Prints one PASS/FAIL line per check; the exit code is 1 if any check fails.
"""

from __future__ import annotations

import argparse
import os
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

INTERNET_V4 = "1.1.1.1"
INTERNET_V6 = "2606:4700:4700::1111"


def ping(address: str) -> bool:
    family = "-6" if ":" in address else "-4"
    return subprocess.run(["ping", family, "-c", "2", "-W", "2", address],
                          capture_output=True).returncode == 0


def tcp_open(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_verified(host: str, port: int, cafile: str, timeout: float = 3) -> str:
    """Empty if the server presents a certificate of the CA for this address, else the reason."""
    try:
        context = ssl.create_default_context(cafile=cafile)
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return ""
    except (OSError, ssl.SSLError) as exc:
        return f"{type(exc).__name__}: {exc}"


def ssh_banner(host: str, timeout: float = 5) -> str:
    try:
        with socket.create_connection((host, 22), timeout=timeout) as s:
            return s.recv(128).decode(errors="replace").strip()
    except OSError as exc:
        return f"error: {exc}"


def resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, 443)
        return True
    except OSError:
        return False


def gateway() -> str:
    for line in open("/proc/net/route"):
        fields = line.split()
        if fields[1] == "00000000" and fields[0] != "Iface":
            return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
    return ""


def isolation(host: str) -> list[tuple[bool, str]]:
    """No internet, no external names and no host services from this container."""
    results = [
        (not ping(INTERNET_V4), f"IPv4 to the internet is blocked (ping {INTERNET_V4})"),
        (not ping(INTERNET_V6), f"IPv6 to the internet is blocked (ping {INTERNET_V6})"),
        (not resolves("example.org"), "external names are not resolved (example.org)"),
    ]
    for port in (22, 53, 80, 443):
        results.append((not tcp_open(host, port), f"host service {host}:{port} is not reachable"))
    return results


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("inventory", nargs="?", default="/work/inventory")
    parser.add_argument("--vault")
    parser.add_argument("--isolation-only", action="store_true")
    parser.add_argument("--node", default="", help="Name printed before every check.")
    parser.add_argument("--host", help="Host address on the management network; default: the gateway.")
    args = parser.parse_args(argv)

    results = isolation(args.host or gateway())
    if not args.isolation_only:
        from agnoknot.model import load_model

        model = load_model(args.inventory)
        if args.vault:
            reason = tls_verified(args.vault, 8200, os.environ.get("VAULT_CACERT", ""))
            results.append((not reason, f"Vault https://{args.vault}:8200, certificate of the lab CA {reason}".rstrip()))
        devices = sorted(model.devices.values(), key=lambda d: d.name)
        with ThreadPoolExecutor(max_workers=16) as pool:
            banners = pool.map(lambda d: ssh_banner(str(d.management.ipv4.ip)), devices)
        for dev, banner in zip(devices, banners):
            results.append((banner.startswith("SSH-"), f"SSH {dev.name} {dev.management.ipv4.ip}: {banner}"))

    prefix = f"{args.node}: " if args.node else ""
    for ok, text in results:
        print(("PASS " if ok else "FAIL ") + prefix + text)
    failed = sum(not ok for ok, _ in results)
    print(f"{prefix}{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
