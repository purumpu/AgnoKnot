"""Change Delta = (E+, E-, Phi) and its application to the model (report, 4.5)."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

KINDS = ("network", "services", "device", "interface", "vlan", "route")


class DeltaError(Exception):
    pass


@dataclass
class AttrChange:
    """One element of Phi.

    kind 'device', 'interface', 'vlan': create or update the object (keys in `unset` are dropped
    first, then `set` is merged in), or delete it with `remove`; 'network', 'services': update the section;
    'route': add or remove the static route given in `route`.
    """

    kind: str
    device: str | None = None
    interface: str | None = None
    vlan: int | None = None
    route: dict[str, Any] | None = None
    set: dict[str, Any] = field(default_factory=dict)
    unset: list[str] = field(default_factory=list)
    remove: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AttrChange:
        if "route" in raw:
            kind = "route"
        elif "interface" in raw:
            kind = "interface"
        elif "vlan" in raw:
            kind = "vlan"
        elif "device" in raw:
            kind = "device"
        elif raw.get("section") in ("network", "services"):
            kind = raw["section"]
        else:
            raise DeltaError(f"cannot tell what attribute change {raw!r} targets")
        return cls(
            kind=kind,
            device=raw.get("device"),
            interface=raw.get("interface"),
            vlan=raw.get("vlan"),
            route=raw.get("route"),
            set=raw.get("set", {}),
            unset=list(raw.get("unset", [])),
            remove=raw.get("remove", False),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.kind in ("network", "services"):
            out["section"] = self.kind
        for key in ("device", "interface", "vlan", "route"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        if self.set:
            out["set"] = self.set
        if self.unset:
            out["unset"] = self.unset
        if self.remove:
            out["remove"] = True
        return out


@dataclass
class Delta:
    E_plus: list[dict[str, Any]] = field(default_factory=list)
    E_minus: list[dict[str, Any]] = field(default_factory=list)
    Phi: list[AttrChange] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Delta:
        unknown = set(raw) - {"links_added", "links_removed", "attributes"}
        if unknown:
            raise DeltaError(f"unknown change sections: {', '.join(sorted(unknown))}")
        return cls(
            E_plus=list(raw.get("links_added", [])),
            E_minus=list(raw.get("links_removed", [])),
            Phi=[AttrChange.from_dict(a) for a in raw.get("attributes", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.E_plus:
            out["links_added"] = self.E_plus
        if self.E_minus:
            out["links_removed"] = self.E_minus
        if self.Phi:
            out["attributes"] = [a.to_dict() for a in self.Phi]
        return out

    def __bool__(self) -> bool:
        return bool(self.E_plus or self.E_minus or self.Phi)


def load_delta(path: str | Path) -> Delta:
    return Delta.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})


def _link_key(link: dict[str, Any]) -> frozenset[str]:
    return frozenset((link["a"], link["b"]))


def _route_key(route: dict[str, Any]) -> tuple[str, str, str]:
    return route["device"], route["prefix"], route["next_hop"]


def _merge(target: dict[str, Any], values: dict[str, Any]) -> None:
    for key, value in values.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge(target[key], value)
        else:
            target[key] = copy.deepcopy(value)


def _update(items: list[dict], match, change: AttrChange, new: dict[str, Any], what: str) -> None:
    found = [i for i, item in enumerate(items) if match(item)]
    if change.remove:
        if not found:
            raise DeltaError(f"cannot remove missing {what}")
        del items[found[0]]
        return
    if found:
        obj = items[found[0]]
    else:
        obj = new
        items.append(obj)
    for key in change.unset:
        obj.pop(key, None)
    _merge(obj, change.set)


def apply_delta(data: dict[str, Any], delta: Delta) -> dict[str, Any]:
    """Target model M' = M + Delta, as a new raw dictionary: E- first, then Phi, then E+."""
    target = copy.deepcopy(data)
    links = target.setdefault("links", [])
    for link in delta.E_minus:
        key = _link_key(link)
        idx = next((i for i, l in enumerate(links) if _link_key(l) == key), None)
        if idx is None:
            raise DeltaError(f"cannot remove missing link {link['a']} -- {link['b']}")
        del links[idx]

    for change in delta.Phi:
        if change.kind in ("network", "services"):
            section = target.setdefault(change.kind, {})
            for key in change.unset:
                section.pop(key, None)
            _merge(section, change.set)
        elif change.kind == "device":
            _update(target.setdefault("devices", []), lambda d: d["name"] == change.device, change,
                    {"name": change.device}, f"device {change.device}")
        elif change.kind == "interface":
            dev = next((d for d in target.get("devices", []) if d["name"] == change.device), None)
            if dev is None:
                raise DeltaError(f"interface change on missing device {change.device}")
            _update(dev.setdefault("interfaces", []), lambda i: i["name"] == change.interface, change,
                    {"name": change.interface}, f"interface {change.device}:{change.interface}")
        elif change.kind == "vlan":
            _update(target.setdefault("vlans", []), lambda v: v["id"] == change.vlan, change,
                    {"id": change.vlan}, f"VLAN {change.vlan}")
        else:
            routes = target.setdefault("static_routes", [])
            key = _route_key(change.route)
            idx = next((i for i, r in enumerate(routes) if _route_key(r) == key), None)
            if change.remove:
                if idx is None:
                    raise DeltaError(f"cannot remove missing route {key}")
                del routes[idx]
            elif idx is None:
                routes.append(copy.deepcopy(change.route))

    existing = {_link_key(l) for l in links}
    for link in delta.E_plus:
        if _link_key(link) in existing:
            raise DeltaError(f"link {link['a']} -- {link['b']} already exists")
        links.append(copy.deepcopy(link))
        existing.add(_link_key(link))
    return target


def _object_change(kind: str, old: dict | None, new: dict | None, ident: dict, skip=()) -> AttrChange | None:
    if new is None:
        return AttrChange(kind, remove=True, **ident)
    old = old or {}
    values = {k: v for k, v in new.items() if k not in skip and old.get(k) != v}
    gone = sorted(
        k for k in old
        if k not in skip and (k not in new or isinstance(old[k], dict) and k in values)
    )
    if not values and not gone:
        return None
    return AttrChange(kind, set=values, unset=gone, **ident)


def diff(old: dict[str, Any], new: dict[str, Any]) -> Delta:
    """Delta between two raw models, so that apply_delta(old, diff(old, new)) is equivalent to new."""
    delta = Delta()
    old_links = {_link_key(l): l for l in old.get("links", [])}
    new_links = {_link_key(l): l for l in new.get("links", [])}
    for key, link in old_links.items():
        if key not in new_links or new_links[key] != link:
            delta.E_minus.append({"a": link["a"], "b": link["b"]})
    for key, link in new_links.items():
        if key not in old_links or old_links[key] != link:
            delta.E_plus.append(copy.deepcopy(link))

    for section in ("network", "services"):
        if old.get(section) != new.get(section):
            change = _object_change(section, old.get(section), new.get(section) or {}, {})
            if change:
                delta.Phi.append(change)

    old_dev = {d["name"]: d for d in old.get("devices", [])}
    new_dev = {d["name"]: d for d in new.get("devices", [])}
    for name in sorted(old_dev.keys() | new_dev.keys()):
        o, n = old_dev.get(name), new_dev.get(name)
        change = _object_change("device", o, n, {"device": name}, skip=("interfaces",))
        if change:
            delta.Phi.append(change)
        if n is None:
            continue
        o_if = {i["name"]: i for i in (o or {}).get("interfaces", [])}
        n_if = {i["name"]: i for i in n.get("interfaces", [])}
        for ifname in sorted(o_if.keys() | n_if.keys()):
            change = _object_change("interface", o_if.get(ifname), n_if.get(ifname),
                                    {"device": name, "interface": ifname})
            if change:
                delta.Phi.append(change)

    old_vlan = {v["id"]: v for v in old.get("vlans", [])}
    new_vlan = {v["id"]: v for v in new.get("vlans", [])}
    for vid in sorted(old_vlan.keys() | new_vlan.keys()):
        change = _object_change("vlan", old_vlan.get(vid), new_vlan.get(vid), {"vlan": vid})
        if change:
            delta.Phi.append(change)

    old_routes = {_route_key(r) for r in old.get("static_routes", [])}
    new_routes = {_route_key(r) for r in new.get("static_routes", [])}
    for key in sorted(old_routes - new_routes):
        delta.Phi.append(AttrChange("route", route=dict(zip(("device", "prefix", "next_hop"), key)), remove=True))
    for key in sorted(new_routes - old_routes):
        delta.Phi.append(AttrChange("route", route=dict(zip(("device", "prefix", "next_hop"), key))))
    return delta
