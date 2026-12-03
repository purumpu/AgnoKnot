"""Uniqueness and referential checks of the model."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from typing import Any

from agnoknot.model.types import Endpoint, Model


@dataclass(frozen=True)
class Issue:
    code: str
    message: str
    where: str = ""

    def __str__(self) -> str:
        return f"[{self.code}] {self.where}: {self.message}" if self.where else f"[{self.code}] {self.message}"


class ModelError(Exception):
    def __init__(self, issues: list[Issue]):
        self.issues = issues
        super().__init__("\n".join(str(i) for i in issues))


def _duplicates(values) -> list:
    return sorted(v for v, n in Counter(values).items() if n > 1)


def check_identifiers(data: dict[str, Any]) -> list[Issue]:
    """Unique identifiers and resolvable references in a schema-valid model."""
    issues: list[Issue] = []
    devices = data.get("devices", [])
    vlan_ids = [v["id"] for v in data.get("vlans", [])]
    known_vlans = set(vlan_ids)

    for name in _duplicates(d["name"] for d in devices):
        issues.append(Issue("duplicate", f"device name {name!r} is not unique", "devices"))
    for vid in _duplicates(vlan_ids):
        issues.append(Issue("duplicate", f"VLAN id {vid} is not unique", "vlans"))

    ports: set[Endpoint] = set()
    for dev in devices:
        where = f"devices.{dev['name']}"
        ifnames = [i["name"] for i in dev.get("interfaces", [])]
        for name in _duplicates(ifnames):
            issues.append(Issue("duplicate", f"interface {name!r} is not unique", where))
        ports.update(Endpoint(dev["name"], n) for n in ifnames)
        mgmt_if = dev.get("management", {}).get("interface")
        if mgmt_if in ifnames:
            issues.append(Issue("reference", f"management interface {mgmt_if} is also a data interface", where))
        if "profile" in dev:
            profile = data.get("profiles", {}).get(dev["profile"])
            if profile is None:
                issues.append(Issue("reference", f"undefined profile {dev['profile']!r}", where))
            else:
                physical = [i["name"] for i in dev.get("interfaces", []) if i["mode"] != "svi"]
                for name in [n for n in physical + [mgmt_if] if n and n not in profile["ports"]]:
                    issues.append(Issue("reference", f"interface {name} is not a port of profile {dev['profile']}",
                                        where))
        for itf in dev.get("interfaces", []):
            used = ([itf["vlan"]] if "vlan" in itf else []) + list(itf.get("vlans", []))
            for vid in sorted(set(used) - known_vlans):
                issues.append(Issue("reference", f"interface {itf['name']} uses undefined VLAN {vid}", where))
        for vid in sorted(set(dev.get("stp", {}).get("root", [])) - known_vlans):
            issues.append(Issue("reference", f"STP root for undefined VLAN {vid}", where))

    device_names = {d["name"] for d in devices}
    control = data["network"]["control_node"]
    if control not in device_names:
        issues.append(Issue("reference", f"control node {control!r} is not a device", "network"))

    endpoint_use: Counter[Endpoint] = Counter()
    lag_pairs: dict[str, set[frozenset[str]]] = defaultdict(set)
    for idx, link in enumerate(data.get("links", [])):
        where = f"links[{idx}]"
        a, b = Endpoint.parse(link["a"]), Endpoint.parse(link["b"])
        if a.device == b.device:
            issues.append(Issue("reference", f"link connects device {a.device} to itself", where))
        for ep in (a, b):
            endpoint_use[ep] += 1
            if ep not in ports:
                issues.append(Issue("reference", f"endpoint {ep} does not exist", where))
        if "lag" in link:
            lag_pairs[link["lag"]].add(frozenset((a.device, b.device)))
    for ep in sorted(ep for ep, n in endpoint_use.items() if n > 1):
        issues.append(Issue("duplicate", f"endpoint {ep} is used by more than one link", "links"))
    for lag, pairs in sorted(lag_pairs.items()):
        if len(pairs) > 1:
            issues.append(Issue("reference", f"aggregated channel {lag} spans different device pairs", "links"))

    for idx, route in enumerate(data.get("static_routes", [])):
        if route["device"] not in device_names:
            issues.append(Issue("reference", f"route on unknown device {route['device']!r}", f"static_routes[{idx}]"))
    return issues


def address_conflicts(model: Model) -> list[Issue]:
    """Duplicate or unusable addresses in the network (part of C4)."""
    issues: list[Issue] = []
    owners: dict[IPv4Address, list[str]] = defaultdict(list)
    for dev in model.devices.values():
        for itf in dev.interfaces.values():
            if itf.ipv4 is None:
                continue
            owners[itf.ipv4.ip].append(f"{dev.name}:{itf.name}")
            if not _host_address(itf.ipv4):
                issues.append(Issue("address", f"{itf.ipv4} is not a host address", f"{dev.name}:{itf.name}"))
    for ip, where in sorted(owners.items()):
        if len(where) > 1:
            issues.append(Issue("address", f"address {ip} is assigned to {', '.join(where)}", "interfaces"))

    mgmt: dict[IPv4Address, list[str]] = defaultdict(list)
    for dev in model.devices.values():
        if dev.management is None:
            continue
        mgmt[dev.management.ipv4.ip].append(dev.name)
        if not _host_address(dev.management.ipv4):
            issues.append(Issue("address", f"{dev.management.ipv4} is not a host address", f"{dev.name}:management"))
    for ip, names in sorted(mgmt.items()):
        if len(names) > 1:
            issues.append(Issue("address", f"management address {ip} is shared by {', '.join(names)}", "devices"))
    return issues


def _host_address(addr: IPv4Interface) -> bool:
    net = addr.network
    if net.prefixlen >= 31:
        return True
    return addr.ip not in (net.network_address, net.broadcast_address)
