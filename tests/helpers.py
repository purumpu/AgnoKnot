"""Helpers for editing raw model dictionaries in tests."""


def device(data: dict, name: str) -> dict:
    return next(d for d in data["devices"] if d["name"] == name)


def interface(data: dict, dev: str, name: str) -> dict:
    return next(i for i in device(data, dev)["interfaces"] if i["name"] == name)


def switch(name: str, ports: list[str], mode: str = "rstp", priority: int = 32768, vlans=(10,), **extra) -> dict:
    """A switch with trunk ports carrying the given VLANs."""
    dev = {
        "name": name,
        "platform": "routeros",
        "role": "distribution",
        "stp": {"mode": mode, "priority": priority},
        "interfaces": [{"name": p, "mode": "trunk", "vlans": list(vlans)} for p in ports],
    }
    dev["stp"].update(extra)
    return dev


def router(name: str, interfaces: dict[str, str]) -> dict:
    """A router with routed interfaces given as {name: address}."""
    return {
        "name": name,
        "platform": "linux",
        "role": "edge",
        "interfaces": [{"name": n, "mode": "routed", "ipv4": a} for n, a in interfaces.items()],
    }


def model_data(devices: list[dict], links: list[tuple], vlans=(10,), routes=(), control=None) -> dict:
    """Raw model; links are (a, b) or (a, b, extra-attributes) tuples."""
    return {
        "network": {"name": "test", "control_node": control or devices[0]["name"]},
        "devices": devices,
        "vlans": [{"id": w, "name": f"v{w}"} for w in vlans],
        "links": [{"a": l[0], "b": l[1], **(l[2] if len(l) > 2 else {})} for l in links],
        "static_routes": [dict(zip(("device", "prefix", "next_hop"), r)) for r in routes],
    }


def ring(n: int, **kwargs) -> dict:
    """n switches s1..sn in a ring, each with ports p1 (to previous) and p2 (to next)."""
    devices = [switch(f"s{i}", ["p1", "p2"], **kwargs) for i in range(1, n + 1)]
    links = [(f"s{i}:p2", f"s{i % n + 1}:p1") for i in range(1, n + 1)]
    return model_data(devices, links)
