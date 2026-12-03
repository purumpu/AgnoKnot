"""Synthetic core/distribution/access topologies for the verification benchmark.

Two core routers; the rest of the nodes form pods. A pod has two distribution
L3 switches (SVI gateways, STP roots, routed uplinks to both cores) and a chain of
access switches closed into an STP ring between them. Every pod carries its own
VLANs; cores have a static route to each pod subnet, distribution switches a default route.
By default the number of pods grows with n; with a fixed number of pods only the pods grow.
"""

from __future__ import annotations

from ipaddress import IPv4Network

POD_SIZE = 10
VLANS_PER_POD = 2
CORES = ("core1", "core2")


def ifname(platform: str, i: int) -> str:
    if platform == "ios":
        return f"Ethernet{i // 4}/{i % 4}"
    if platform == "routeros":
        return f"ether{i + 1}"
    return f"eth{i + 1}"


class _Builder:
    def __init__(self) -> None:
        self.devices: dict[str, dict] = {}
        self.links: list[dict] = []
        self.routes: list[dict] = []
        self.p2p = IPv4Network("172.16.0.0/12").subnets(new_prefix=30)

    def device(self, name: str, platform: str, role: str, stp: dict | None = None) -> None:
        dev = {"name": name, "platform": platform, "role": role, "interfaces": []}
        if stp:
            dev["stp"] = stp
        self.devices[name] = dev

    def port(self, dev: str, **attrs) -> str:
        d = self.devices[dev]
        name = ifname(d["platform"], len(d["interfaces"]))
        d["interfaces"].append({"name": name, **attrs})
        return f"{dev}:{name}"

    def link(self, a: str, b: str) -> None:
        self.links.append({"a": a, "b": b})

    def routed(self, u: str, v: str) -> tuple[str, str]:
        """Point-to-point /30 between u and v; returns their addresses."""
        net = next(self.p2p)
        a, b = (f"{ip}/30" for ip in net.hosts())
        self.link(self.port(u, mode="routed", ipv4=a), self.port(v, mode="routed", ipv4=b))
        return a.split("/")[0], b.split("/")[0]

    def trunk(self, u: str, v: str, vlans: list[int]) -> None:
        self.link(self.port(u, mode="trunk", vlans=vlans), self.port(v, mode="trunk", vlans=vlans))


def pods(n: int, count: int | None = None) -> list[int]:
    """Number of access switches in every pod so that the network has exactly n nodes."""
    count = count or max(1, round((n - len(CORES)) / POD_SIZE))
    access = n - len(CORES) - 2 * count
    if access < count:
        raise ValueError(f"n = {n} is too small for a core/distribution/access topology")
    return [access // count + (1 if p < access % count else 0) for p in range(count)]


def generate(n: int, pod_count: int | None = None) -> dict:
    """Raw model with n devices that passes the pre-flight check."""
    sizes = pods(n, pod_count)
    g = _Builder()
    g.device("core1", "ios", "core")
    g.device("core2", "linux", "core")
    g.routed("core1", "core2")

    vlans = []
    for p, size in enumerate(sizes, start=1):
        ids = [VLANS_PER_POD * (p - 1) + 10 + k for k in range(VLANS_PER_POD)]
        vlans += [{"id": w, "name": f"pod{p}-v{w}"} for w in ids]
        d1, d2 = f"p{p}-dist1", f"p{p}-dist2"
        g.device(d1, "ios", "distribution", {"mode": "rstp", "priority": 4096, "root": ids})
        g.device(d2, "ios", "distribution", {"mode": "rstp", "priority": 8192})

        for k, w in enumerate(ids):
            g.port(d1, mode="svi", vlan=w, ipv4=f"10.{p}.{k}.2/24")
            g.port(d2, mode="svi", vlan=w, ipv4=f"10.{p}.{k}.3/24")

        for dist in (d1, d2):
            gw = None
            for core in CORES:
                core_ip, dist_ip = g.routed(core, dist)
                gw = gw or core_ip
                if dist == d1:
                    g.routes += [{"device": core, "prefix": f"10.{p}.{k}.0/24", "next_hop": dist_ip}
                                 for k in range(VLANS_PER_POD)]
            g.routes.append({"device": dist, "prefix": "0.0.0.0/0", "next_hop": gw})

        chain = [d1]
        for a in range(1, size + 1):
            name = f"p{p}-acc{a}"
            g.device(name, "routeros" if a % 2 else "ios", "access", {"mode": "rstp"})
            chain.append(name)
        chain.append(d2)
        for u, v in zip(chain, chain[1:]):
            g.trunk(u, v, ids)
        g.trunk(d2, d1, ids)

    return {
        "network": {"name": f"synthetic-{n}", "control_node": "core1"},
        "devices": list(g.devices.values()),
        "links": g.links,
        "vlans": vlans,
        "static_routes": g.routes,
    }


def change(data: dict) -> dict:
    """Delta that adds a dual-homed access switch to pod 1 and a second route from core2 to the
    first pod subnet via p1-dist2, as a raw change document."""
    p1 = [d for d in data["devices"] if d["name"].startswith("p1-")]
    vlans = [i["vlan"] for d in p1 for i in d["interfaces"] if d["name"] == "p1-dist1" and i["mode"] == "svi"]
    used = {d["name"]: len(d["interfaces"]) for d in p1}
    platform = {d["name"]: d["platform"] for d in p1}
    new_ports = {d: ifname(platform[d], used[d]) for d in ("p1-dist1", "p1-dist2")}
    trunk = {"mode": "trunk", "vlans": vlans}
    ports = {f"{d['name']}:{i['name']}": i for d in data["devices"] for i in d["interfaces"]}
    uplink = next(l["b"] for l in data["links"] if l["a"].startswith("core2:") and l["b"].startswith("p1-dist2:"))
    next_hop = ports[uplink]["ipv4"].split("/")[0]
    return {
        "attributes": [
            {"device": "p1-acc-new", "set": {
                "platform": "routeros", "role": "access", "stp": {"mode": "rstp"},
                "interfaces": [{"name": "ether1", **trunk}, {"name": "ether2", **trunk}],
            }},
            *({"device": d, "interface": port, "set": trunk} for d, port in new_ports.items()),
            {"route": {"device": "core2", "prefix": "10.1.0.0/24", "next_hop": next_hop}},
        ],
        "links_added": [
            {"a": "p1-acc-new:ether1", "b": f"p1-dist1:{new_ports['p1-dist1']}"},
            {"a": "p1-acc-new:ether2", "b": f"p1-dist2:{new_ports['p1-dist2']}"},
        ],
    }
