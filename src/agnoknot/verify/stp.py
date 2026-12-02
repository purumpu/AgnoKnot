"""Spanning tree analysis of VLAN subgraphs (report, 4.4)."""

from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

from agnoknot.model import Model
from agnoknot.verify.report import TopologyWarning

INCOMPATIBLE_WITH_PVST = {"rstp", "mstp"}


def b(model: Model, v: str) -> tuple[int, str]:
    """Bridge identifier b(v) = (pi(v), MAC(v)); the node name stands in for a missing MAC."""
    stp = model.devices[v].stp
    return stp.priority, stp.bridge_mac or v


def B(G: nx.MultiGraph) -> set[str]:
    """Set of bridges B(G), as edge keys; parallel edges are never bridges."""
    return {next(iter(G[u][v])) for u, v in nx.bridges(G)}


def E_cyc(G_w: nx.MultiGraph) -> set[str]:
    """Cyclic edges (4.10): E_w minus B(G_w)."""
    bridges = B(G_w)
    return {k for _, _, k in G_w.edges(keys=True) if k not in bridges}


def V_cyc(G_w: nx.MultiGraph) -> set[str]:
    """Cyclic nodes (4.10): nodes incident to an edge of E_w^cyc."""
    cyc = E_cyc(G_w)
    return {n for u, v, k in G_w.edges(keys=True) if k in cyc for n in (u, v)}


def rings(G_w: nx.MultiGraph) -> list[nx.MultiGraph]:
    """Connected parts of the subgraph formed by cyclic edges."""
    cyc = E_cyc(G_w)
    R = G_w.edge_subgraph([(u, v, k) for u, v, k in G_w.edges(keys=True) if k in cyc])
    return [R.subgraph(c) for c in nx.connected_components(R)]


def violations_4_14(model: Model, w: int, G_w: nx.MultiGraph) -> set[str]:
    """Nodes of V_w^cyc with sigma_w(v) = 0, i.e. violations of condition (4.14)."""
    return {v for v in V_cyc(G_w) if not model.sigma(w, v)}


@dataclass
class SpanningTree:
    """Expected active topology of VLAN w: roots r_w, costs delta(v), tree T_w and blocked edges."""

    w: int
    roots: list[str] = field(default_factory=list)
    delta: dict[str, int] = field(default_factory=dict)
    T_w: set[str] = field(default_factory=set)
    blocked: set[str] = field(default_factory=set)


def stp_domain(model: Model, w: int, G_w: nx.MultiGraph) -> nx.MultiGraph:
    """Subgraph of G_w induced by nodes that run STP for VLAN w."""
    return G_w.subgraph(v for v in G_w if model.sigma(w, v))


def spanning_tree(model: Model, w: int, G_w: nx.MultiGraph) -> SpanningTree:
    """Root election (4.11) and shortest root paths (4.12) in every component of the STP domain."""
    dom = stp_domain(model, w, G_w)
    tree = SpanningTree(w)
    for comp in sorted(nx.connected_components(dom), key=lambda c: min(b(model, v) for v in c)):
        r_w = min(comp, key=lambda v: b(model, v))
        tree.roots.append(r_w)
        part = dom.subgraph(comp)
        delta = nx.single_source_dijkstra_path_length(
            part, r_w, weight=lambda u, v, edges: min(e["cost"] for e in edges.values())
        )
        tree.delta.update(delta)
        for v in comp:
            if v == r_w:
                continue
            candidates = (
                (delta[u] + data["cost"], b(model, u), key)
                for _, u, key, data in part.edges(v, keys=True, data=True)
            )
            tree.T_w.add(min(candidates)[2])
        tree.blocked |= {k for _, _, k in part.edges(keys=True)} - tree.T_w
    return tree


def stp_warnings(model: Model, w: int, G_w: nx.MultiGraph, tree: SpanningTree) -> list[TopologyWarning]:
    """Non-blocking STP findings: unexpected root, mixed protocol modes, blocked faster link."""
    found: list[TopologyWarning] = []
    designated = {v for v, dev in model.devices.items() if w in dev.stp.root}
    dom = stp_domain(model, w, G_w)
    for r_w in tree.roots:
        comp = nx.node_connected_component(dom, r_w)
        if len(comp) > 1 and designated and r_w not in designated:
            expected = sorted(designated & comp) or sorted(designated)
            found.append(TopologyWarning(
                "stp_root",
                f"VLAN {w}: root bridge is {r_w}, expected {', '.join(expected)}",
                nodes=(r_w, *expected),
                vlan=w,
            ))

    speeds = {k: d["speed"] for _, _, k, d in G_w.edges(keys=True, data=True)}
    for ring in rings(G_w):
        nodes = sorted(ring)
        modes = {model.devices[v].stp.mode for v in nodes if model.sigma(w, v)}
        if "pvst" in modes and modes & INCOMPATIBLE_WITH_PVST:
            found.append(TopologyWarning(
                "stp_mode",
                f"VLAN {w}: ring {'-'.join(nodes)} mixes STP modes {', '.join(sorted(modes))}",
                nodes=tuple(nodes),
                vlan=w,
            ))
        keys = {k for _, _, k in ring.edges(keys=True)}
        active = keys & tree.T_w
        if not active:
            continue
        slowest = min(speeds[k] for k in active)
        for k in sorted(keys & tree.blocked):
            if speeds[k] > slowest:
                found.append(TopologyWarning(
                    "stp_blocked_bandwidth",
                    f"VLAN {w}: blocked link {k} ({speeds[k]} Mb/s) is faster than an active one ({slowest} Mb/s)",
                    links=(k,),
                    vlan=w,
                ))
    return found
