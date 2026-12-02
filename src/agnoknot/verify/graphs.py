"""Graphs of the three levels built from the model (report, 4.2-4.3; ФВ-4)."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

import networkx as nx

from agnoknot.model import Endpoint, Link, Model
from agnoknot.model.types import rstp_port_cost


def s(model: Model, link: Link) -> bool:
    """s(e): the link is administratively up at both ends."""
    return model.interface(link.a).enabled and model.interface(link.b).enabled


def physical_graph(model: Model) -> nx.MultiGraph:
    """G = (V, E) restricted to active links; one edge per link, keyed by the link name."""
    G = nx.MultiGraph()
    for name, dev in model.devices.items():
        G.add_node(name, platform=dev.platform, role=dev.role)
    for link in model.links:
        if s(model, link):
            G.add_edge(link.a.device, link.b.device, key=str(link), links=(link,), speed=link.speed, cost=link.cost)
    return G


def W(model: Model) -> list[int]:
    """Set of VLANs of the network."""
    return sorted(model.vlans)


def V_w(model: Model, w: int) -> set[str]:
    """Nodes on which VLAN w is present (carried by a port or terminated by an SVI)."""
    return {
        dev.name
        for dev in model.devices.values()
        for itf in dev.interfaces.values()
        if w in itf.allowed_vlans or (itf.mode == "svi" and itf.vlan == w)
    }


def vlan_graph(model: Model, w: int) -> nx.MultiGraph:
    """G_w by formula (4.2); members of one aggregated channel are merged into one edge."""
    G_w = nx.MultiGraph()
    G_w.add_nodes_from(V_w(model, w))
    groups: dict[str, list[Link]] = {}
    for link in model.links:
        if not s(model, link):
            continue
        if w not in model.interface(link.a).allowed_vlans & model.interface(link.b).allowed_vlans:
            continue
        groups.setdefault(f"lag:{link.lag}" if link.lag else str(link), []).append(link)
    for key, members in groups.items():
        speed = sum(l.speed for l in members)
        if len(members) == 1:
            cost = members[0].cost
        elif any(l.stp_cost is not None for l in members):
            cost = min(l.cost for l in members)
        else:
            cost = rstp_port_cost(speed)
        u, v = members[0].a.device, members[0].b.device
        G_w.add_edge(u, v, key=key, links=tuple(members), speed=speed, cost=cost)
    return G_w


def kappa(G: nx.Graph) -> int:
    return nx.number_connected_components(G) if G.number_of_nodes() else 0


def mu(G_w: nx.MultiGraph) -> int:
    """Cyclomatic number (4.8): mu = |E_w| - |V_w| + kappa(G_w)."""
    return G_w.number_of_edges() - G_w.number_of_nodes() + kappa(G_w)


def l2_segments(model: Model) -> list[list[Endpoint]]:
    """Groups of enabled L3 interfaces that share a link-layer broadcast domain."""
    H = nx.Graph()
    for w in W(model):
        G_w = vlan_graph(model, w)
        H.add_nodes_from(("vlan", w, v) for v in G_w.nodes)
        H.add_edges_from((("vlan", w, u), ("vlan", w, v)) for u, v in G_w.edges())

    l3 = {
        Endpoint(dev.name, itf.name): itf
        for dev in model.devices.values()
        for itf in dev.interfaces.values()
        if itf.ipv4 is not None and itf.enabled
    }
    H.add_nodes_from(l3)
    for ep, itf in l3.items():
        if itf.mode == "svi":
            H.add_edge(ep, ("vlan", itf.vlan, ep.device))
    for link in model.links:
        if not s(model, link):
            continue
        for here, there in ((link.a, link.b), (link.b, link.a)):
            if here not in l3:
                continue
            peer = model.interface(there)
            if there in l3:
                H.add_edge(here, there)
            elif peer.mode == "access":
                H.add_edge(here, ("vlan", peer.vlan, there.device))

    segments = []
    for comp in nx.connected_components(H):
        members = sorted(n for n in comp if isinstance(n, Endpoint))
        if members:
            segments.append(members)
    return sorted(segments)


def l3_graph(model: Model) -> nx.Graph:
    """G_L3: nodes are adjacent when their interfaces share a subnet and a link-layer domain."""
    G_L3 = nx.Graph()
    G_L3.add_nodes_from(model.devices)
    for segment in l2_segments(model):
        for i, a in enumerate(segment):
            net_a = model.interface(a).ipv4.network
            for b in segment[i + 1:]:
                if a.device != b.device and model.interface(b).ipv4.network == net_a:
                    G_L3.add_edge(a.device, b.device, subnet=net_a)
    return G_L3


def D(model: Model) -> list[IPv4Network]:
    """Destination prefixes of static routes."""
    return sorted({r.prefix for r in model.static_routes})


def address_owner(model: Model) -> dict[IPv4Address, str]:
    return {
        itf.ipv4.ip: dev.name
        for dev in model.devices.values()
        for itf in dev.interfaces.values()
        if itf.ipv4 is not None and itf.enabled
    }


def h(model: Model, d: IPv4Network) -> tuple[dict[str, str | None], dict[str, IPv4Address]]:
    """Next-hop function h_d by longest-prefix match over connected and static routes.

    Connected routes win over static ones of equal length; among equal static routes the
    lowest next hop is taken, so that h_d stays a function. Returns h_d and the next hops
    that do not belong to any node of the model.
    """
    owner = address_owner(model)
    connected: dict[str, list[IPv4Network]] = {v: [] for v in model.devices}
    for dev in model.devices.values():
        for itf in dev.interfaces.values():
            if itf.ipv4 is not None and itf.enabled:
                connected[dev.name].append(itf.ipv4.network)

    h_d: dict[str, str | None] = {}
    unresolved: dict[str, IPv4Address] = {}
    for v in model.devices:
        best = (-1, 1, None)
        for net in connected[v]:
            if d.subnet_of(net):
                best = max(best, (net.prefixlen, 1, None), key=lambda t: t[:2])
        for r in model.static_routes:
            if r.device == v and d.subnet_of(r.prefix):
                cand = (r.prefix.prefixlen, 0, r.next_hop)
                if cand[:2] > best[:2] or (cand[:2] == best[:2] and best[2] is not None and r.next_hop < best[2]):
                    best = cand
        next_hop = best[2]
        if next_hop is None:
            h_d[v] = None
        elif next_hop in owner and owner[next_hop] != v:
            h_d[v] = owner[next_hop]
        else:
            h_d[v] = None
            unresolved[v] = next_hop
    return h_d, unresolved


def forwarding_graph(model: Model, d: IPv4Network) -> nx.DiGraph:
    """D_d by formula (4.3): at most one outgoing arc per node."""
    h_d, _ = h(model, d)
    D_d = nx.DiGraph()
    D_d.add_nodes_from(model.devices)
    D_d.add_edges_from((v, u) for v, u in h_d.items() if u is not None)
    return D_d
