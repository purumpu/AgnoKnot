"""Pre-flight check of a change, steps a)-g) of the algorithm in subsection 4.6 (ФВ-4-ФВ-6)."""

from __future__ import annotations

from agnoknot.model import Model, ModelError, parse_model
from agnoknot.verify.conditions import c1, c2, c3, c4
from agnoknot.verify.delta import Delta, DeltaError, apply_delta
from agnoknot.verify.graphs import D, D_delta, mu, next_hops, physical_graph, vlan_graphs
from agnoknot.verify.report import Report, TopologyWarning, Violation
from agnoknot.verify.stp import B, V_cyc, spanning_tree, stp_warnings


def preflight(current: Model, delta: Delta | None = None, full: bool = False) -> Report:
    """Decide whether Delta may be deployed: Valid(Delta) = C1 and C2 and C3 and C4.

    By default C3 and the route warnings are checked incrementally, only for the prefixes D_delta
    whose forwarding graphs Delta can change; for the other prefixes D'_d = D_d. The decision then
    equals that of the full check provided the current model was admitted, i.e. satisfies C3.
    With full=True, or without Delta, every prefix of D(M') is checked.
    """
    report = Report()

    # a) target model M' = M + Delta
    try:
        target_data = apply_delta(current.raw, delta) if delta else current.raw
    except DeltaError as exc:
        report.violations.append(Violation("schema", str(exc)))
        return report

    # b) schema of M' and condition C4
    try:
        target = parse_model(target_data, check_addresses=False)
    except ModelError as exc:
        report.violations += [Violation("schema", str(i)) for i in exc.issues]
        return report
    graphs = vlan_graphs(target)
    report.violations += c4(target, graphs)

    # c) G' and isolated nodes
    G_new = physical_graph(target)
    report.violations += c1(target, G_new)

    # d) VLAN subgraphs, rings and spanning trees
    report.violations += c2(target, graphs)
    for w, G_w in graphs.items():
        tree = spanning_tree(target, w, G_w)
        report.vlans[w] = {
            "mu": mu(G_w),
            "cyclic_nodes": sorted(V_cyc(G_w)),
            "roots": tree.roots,
            "blocked": sorted(tree.blocked),
        }
        report.warnings += stp_warnings(target, w, G_w, tree)

    # e) forwarding graphs D'_d
    prefixes = D(target) if full or not delta else D_delta(current, target)
    hops = next_hops(target, prefixes)
    report.violations += c3(target, hops)
    for d in sorted(hops):
        for v, next_hop in sorted(hops[d][1].items()):
            report.warnings.append(TopologyWarning(
                "route", f"{v}: next hop {next_hop} for {d} is outside the model", nodes=(v,)
            ))

    # f) new bridges B(G') minus B(G)
    B_new = B(G_new)
    report.bridges = sorted(B_new)
    B_old = B(physical_graph(current)) if delta else B_new
    for key in sorted(B_new - B_old):
        report.warnings.append(TopologyWarning("bridge", f"link {key} becomes a single point of failure",
                                               links=(key,)))

    # g) decision: report.valid
    return report

