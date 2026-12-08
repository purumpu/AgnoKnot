"""Admission conditions C1-C4: reachability, STP protection of rings, forwarding loops, addressing."""

from __future__ import annotations

from ipaddress import IPv4Network

import networkx as nx

from agnoknot.model import Model, address_conflicts
from agnoknot.verify.graphs import D, l2_segments, next_hops, physical_graph, vlan_graphs
from agnoknot.verify.report import Violation
from agnoknot.verify.stp import V_cyc, unprotected_ring_nodes


def V_iso(model: Model, G: nx.MultiGraph | None = None) -> set[str]:
    """Isolated nodes V_iso: not reachable from the control node c."""
    G = physical_graph(model) if G is None else G
    return set(G) - nx.node_connected_component(G, model.control_node)


def c1(model: Model, G: nx.MultiGraph | None = None) -> list[Violation]:
    iso = sorted(V_iso(model, G))
    if not iso:
        return []
    return [Violation("C1", f"nodes unreachable from {model.control_node}: {', '.join(iso)}", nodes=tuple(iso))]


def c2(model: Model, graphs: dict[int, nx.MultiGraph] | None = None) -> list[Violation]:
    """Condition C2 for every VLAN: each ring node runs STP for that VLAN."""
    graphs = vlan_graphs(model) if graphs is None else graphs
    found = []
    for w, G_w in graphs.items():
        bad = sorted(unprotected_ring_nodes(model, w, G_w))
        if bad:
            ring = sorted(V_cyc(G_w))
            found.append(Violation(
                "C2",
                f"VLAN {w}: ring through {', '.join(ring)} is not protected by STP on {', '.join(bad)}",
                nodes=tuple(bad),
                vlan=w,
            ))
    return found


def forwarding_cycle(h_d: dict[str, str | None]) -> list[str] | None:
    """First cycle of a functional graph found by following v, h_d(v), h_d(h_d(v)), ..."""
    done: set[str] = set()
    for start in sorted(h_d):
        path: dict[str, int] = {}
        v = start
        while v is not None and v not in done and v not in path:
            path[v] = len(path)
            v = h_d[v]
        if v is not None and v in path:
            return list(path)[path[v]:]
        done |= path.keys()
    return None


def c3(model: Model, hops: dict | None = None) -> list[Violation]:
    """Forwarding graphs F_d contain no cycles; hops are next_hops() of the prefixes to check, all of D by default."""
    hops = next_hops(model, D(model)) if hops is None else hops
    found = []
    for d in sorted(hops):
        cycle = forwarding_cycle(hops[d][0])
        if cycle:
            found.append(Violation(
                "C3",
                f"prefix {d}: forwarding loop {' -> '.join(cycle + cycle[:1])}",
                nodes=tuple(cycle),
                prefix=str(d),
            ))
    return found


def c4(model: Model, graphs: dict[int, nx.MultiGraph] | None = None) -> list[Violation]:
    """Addresses are unique, and L3 interfaces of one link-layer segment share a subnet."""
    found = [
        Violation("C4", i.message if i.where in ("interfaces", "devices") else f"{i.where}: {i.message}")
        for i in address_conflicts(model)
    ]
    for segment in l2_segments(model, graphs):
        nets: dict[IPv4Network, list[str]] = {}
        for ep in segment:
            nets.setdefault(model.interface(ep).ipv4.network, []).append(str(ep))
        if len(nets) > 1:
            parts = "; ".join(f"{net}: {', '.join(eps)}" for net, eps in sorted(nets.items()))
            found.append(Violation(
                "C4",
                f"interfaces in one segment belong to different subnets ({parts})",
                nodes=tuple(sorted({ep.device for ep in segment})),
            ))
    return found
