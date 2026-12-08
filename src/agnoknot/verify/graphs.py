"""Graphs of the three levels built from the model: physical, VLAN and forwarding."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Interface, IPv4Network

import networkx as nx

from agnoknot.model import Endpoint, Link, Model
from agnoknot.model.types import StaticRoute, rstp_port_cost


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
    """G_w: links that carry VLAN w; members of one aggregated channel are merged into one edge."""
    links = [
        link for link in model.links
        if s(model, link) and w in model.interface(link.a).allowed_vlans & model.interface(link.b).allowed_vlans
    ]
    return _vlan_graph(sorted(V_w(model, w)), links)


def vlan_graphs(model: Model) -> dict[int, nx.MultiGraph]:
    """G_w for every VLAN of W, in one pass over interfaces and links: each G_w gets only its own members."""
    nodes: dict[int, list[str]] = {w: [] for w in W(model)}
    for dev in model.devices.values():
        present = set()
        for itf in dev.interfaces.values():
            present |= itf.allowed_vlans
            if itf.mode == "svi":
                present.add(itf.vlan)
        for w in present & nodes.keys():
            nodes[w].append(dev.name)
    links: dict[int, list[Link]] = {w: [] for w in nodes}
    for link in model.links:
        if s(model, link):
            for w in model.interface(link.a).allowed_vlans & model.interface(link.b).allowed_vlans & nodes.keys():
                links[w].append(link)
    return {w: _vlan_graph(nodes[w], links[w]) for w in nodes}


def _vlan_graph(nodes: list[str], links: list[Link]) -> nx.MultiGraph:
    G_w = nx.MultiGraph()
    G_w.add_nodes_from(nodes)
    groups: dict[str, list[Link]] = {}
    for link in links:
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
    """Cyclomatic number mu = |E_w| - |V_w| + kappa(G_w)."""
    return G_w.number_of_edges() - G_w.number_of_nodes() + kappa(G_w)


def l2_segments(model: Model, graphs: dict[int, nx.MultiGraph] | None = None) -> list[list[Endpoint]]:
    """Groups of enabled L3 interfaces that share a link-layer broadcast domain."""
    graphs = vlan_graphs(model) if graphs is None else graphs
    H = nx.Graph()
    for w, G_w in graphs.items():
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


def _l3_state(model: Model) -> dict[tuple[str, str], IPv4Interface]:
    return {
        (dev.name, itf.name): itf.ipv4
        for dev in model.devices.values()
        for itf in dev.interfaces.values()
        if itf.ipv4 is not None and itf.enabled
    }


def D_delta(current: Model, target: Model) -> list[IPv4Network]:
    """Prefixes d of D(M') whose h_d may differ between M and M'.

    h_d(v) depends only on the connected networks and static routes of v that cover d and on the
    owner of the chosen next hop. So d is affected only if it lies inside the prefix of an added or
    removed route, inside an old or new subnet of a changed L3 interface, or inside the prefix of
    a route whose next hop is an old or new address of such an interface.
    """
    old_if, new_if = _l3_state(current), _l3_state(target)
    changed = [a for key in old_if.keys() | new_if.keys() if old_if.get(key) != new_if.get(key)
               for a in (old_if.get(key), new_if.get(key)) if a is not None]
    addresses = {a.ip for a in changed}
    old_routes, new_routes = set(current.static_routes), set(target.static_routes)
    covering = {a.network for a in changed}
    covering |= {r.prefix for r in old_routes ^ new_routes}
    covering |= {r.prefix for r in old_routes | new_routes if r.next_hop in addresses}
    return [d for d in D(target) if any(d.subnet_of(p) for p in covering)]


def address_owner(model: Model) -> dict[IPv4Address, str]:
    return {
        itf.ipv4.ip: dev.name
        for dev in model.devices.values()
        for itf in dev.interfaces.values()
        if itf.ipv4 is not None and itf.enabled
    }


def h(model: Model, d: IPv4Network) -> tuple[dict[str, str | None], dict[str, IPv4Address]]:
    """Next-hop function h_d over connected and static routes.

    Returns h_d and the next hops that do not belong to any node of the model.
    """
    return next_hops(model, [d])[d]


def next_hops(model: Model, prefixes) -> dict[IPv4Network, tuple[dict[str, str | None], dict[str, IPv4Address]]]:
    """h(model, d) for every d of prefixes; address and route tables are built once."""
    owner = address_owner(model)
    connected: dict[str, list[IPv4Network]] = {v: [] for v in model.devices}
    for dev in model.devices.values():
        for itf in dev.interfaces.values():
            if itf.ipv4 is not None and itf.enabled:
                connected[dev.name].append(itf.ipv4.network)
    routes: dict[str, list[StaticRoute]] = {}
    for r in model.static_routes:
        routes.setdefault(r.device, []).append(r)
    return {d: _h(model, d, owner, connected, routes) for d in prefixes}


def _h(model, d, owner, connected, routes):
    h_d: dict[str, str | None] = {}
    unresolved: dict[str, IPv4Address] = {}
    for v in model.devices:
        # Rules: 1) the longest matching prefix wins; 2) at equal length a connected route
        # beats a static one; 3) among equal static routes the lowest next hop is taken.
        best_len = max((net.prefixlen for net in connected[v] if d.subnet_of(net)), default=-1)
        next_hop = None
        for r in routes.get(v, ()):
            if not d.subnet_of(r.prefix) or r.prefix.prefixlen < best_len:
                continue
            if r.prefix.prefixlen > best_len:
                best_len, next_hop = r.prefix.prefixlen, r.next_hop
            elif next_hop is not None and r.next_hop < next_hop:
                next_hop = r.next_hop
        if next_hop is None:
            h_d[v] = None
        elif next_hop in owner and owner[next_hop] != v:
            h_d[v] = owner[next_hop]
        else:
            h_d[v] = None
            unresolved[v] = next_hop
    return h_d, unresolved


def forwarding_graph(model: Model, d: IPv4Network) -> nx.DiGraph:
    """F_d: forwarding graph of prefix d, at most one outgoing arc per node."""
    h_d, _ = h(model, d)
    F_d = nx.DiGraph()
    F_d.add_nodes_from(model.devices)
    F_d.add_edges_from((v, u) for v, u in h_d.items() if u is not None)
    return F_d
