"""Isolation and reachability check of the lab, run inside the system container.

python /opt/lab/check.py /work/inventory [--vault 10.255.0.5]
Prints one PASS/FAIL line per check; the exit code is 1 if any check fails.
"""

from __future__ import annotations

import socket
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


def main(argv: list[str]) -> int:
    from agnoknot.model import load_model

    vault = None
    if "--vault" in argv:
        i = argv.index("--vault")
        vault, argv = argv[i + 1], argv[:i] + argv[i + 2:]
    model = load_model(argv[0] if argv else "/work/inventory")
    results: list[tuple[bool, str]] = []

    results.append((not ping(INTERNET_V4), f"IPv4 to the internet is blocked (ping {INTERNET_V4})"))
    results.append((not ping(INTERNET_V6), f"IPv6 to the internet is blocked (ping {INTERNET_V6})"))
    results.append((not resolves("example.org"), "external names are not resolved (example.org)"))
    host = gateway()
    for port in (22, 53, 80, 443):
        results.append((not tcp_open(host, port), f"host service {host}:{port} is not reachable"))
    if vault:
        results.append((tcp_open(vault, 8200), f"Vault {vault}:8200 is reachable"))

    devices = sorted(model.devices.values(), key=lambda d: d.name)
    with ThreadPoolExecutor(max_workers=16) as pool:
        banners = pool.map(lambda d: ssh_banner(str(d.management.ipv4.ip)), devices)
    for dev, banner in zip(devices, banners):
        results.append((banner.startswith("SSH-"), f"SSH {dev.name} {dev.management.ipv4.ip}: {banner}"))

    for ok, text in results:
        print(("PASS " if ok else "FAIL ") + text)
    failed = sum(not ok for ok, _ in results)
    print(f"{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
