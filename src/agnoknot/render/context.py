"""Vendor-neutral layer: one device of the model as template input (report, 5.3)."""

from __future__ import annotations

import re
from typing import Any

from agnoknot.model import Device, Interface, Model

SWITCHPORT = ("access", "trunk")
# Passwords and keys are never in the model; deployment replaces this placeholder with values from Vault.
SECRET = "<from-vault>"
UNUSED = "unused"


class RenderError(Exception):
    pass


def device_context(model: Model, name: str) -> dict[str, Any]:
    """Data that every platform template receives in the same form."""
    dev = model.devices[name]
    lag_of = {ep.interface: link.lag for link in model.links if link.lag
              for ep in (link.a, link.b) if ep.device == name}
    vlans = _vlans(model, dev, lag_of)
    services = model.services
    return {
        "hostname": dev.name,
        "platform": dev.platform,
        "role": dev.role,
        "interfaces": [_interface(itf, lag_of.get(itf.name)) for itf in dev.interfaces.values()],
        # Ports of the profile outside the model and outside management are shut down and marked.
        "unused_ports": [p for p in dev.ports if p not in dev.interfaces
                         and not (dev.management and p == dev.management.interface)],
        "unused_description": UNUSED,
        "lags": _lags(dev, lag_of),
        "vlans": vlans,
        "switching": bool(vlans) or dev.stp.enabled,
        "stp": {"mode": dev.stp.mode, "priority": dev.stp.priority, "root": sorted(dev.stp.root)},
        "routes": [r for r in model.static_routes if r.device == name],
        "management_vrf": dev.management.vrf if dev.management else None,
        "services": {
            "ntp": services.get("ntp", []),
            "dns": services.get("dns", []),
            "syslog": services.get("syslog", []),
            "banner": services.get("banner"),
            "ssh": services.get("ssh", {}),
            "domain": services.get("domain"),
            "users": services.get("users", []),
        },
        "secret": SECRET,
    }


def _interface(itf: Interface, lag: str | None) -> dict[str, Any]:
    return {
        "name": itf.name,
        "description": itf.description,
        "enabled": itf.enabled,
        "mode": itf.mode,
        "vlan": itf.vlan,
        "vlans": sorted(itf.vlans),
        "ipv4": itf.ipv4,
        "lag": lag,
    }


def _lags(dev: Device, lag_of: dict[str, str]) -> list[dict[str, Any]]:
    """Aggregated channels; a channel takes its switchport settings from its members."""
    lags = []
    for lag in sorted(set(lag_of.values())):
        members = [dev.interfaces[n] for n in sorted(n for n, l in lag_of.items() if l == lag)]
        if len({(m.mode, m.vlan, m.vlans) for m in members}) > 1:
            raise RenderError(f"{dev.name}: members of {lag} have different port settings")
        number = re.search(r"\d+$", lag)
        if number is None:
            raise RenderError(f"{dev.name}: aggregated channel name {lag!r} must end with a number")
        first = members[0]
        lags.append({
            "name": lag,
            "number": int(number.group()),
            "members": [m.name for m in members],
            "mode": first.mode,
            "vlan": first.vlan,
            "vlans": sorted(first.vlans),
        })
    return lags


def _vlans(model: Model, dev: Device, lag_of: dict[str, str]) -> list[dict[str, Any]]:
    """VLANs present on the device with their tagged and untagged ports (a channel counts as one port)."""
    used: dict[int, dict[str, Any]] = {}

    def entry(w: int) -> dict[str, Any]:
        vlan = model.vlans[w]
        return used.setdefault(w, {"id": w, "name": vlan.name, "tagged": [], "untagged": [], "svi": None})

    for itf in dev.interfaces.values():
        port = lag_of.get(itf.name, itf.name)
        if itf.mode in SWITCHPORT:
            for w in sorted(itf.allowed_vlans):
                ports = entry(w)["tagged" if itf.mode == "trunk" else "untagged"]
                if port not in ports:
                    ports.append(port)
        elif itf.mode == "svi":
            entry(itf.vlan)["svi"] = itf.name
    return [used[w] for w in sorted(used)]
