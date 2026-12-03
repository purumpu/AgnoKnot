from ipaddress import IPv4Address, IPv4Network

from agnoknot.model import Endpoint, parse_model
from agnoknot.verify.graphs import (
    D, V_w, W, forwarding_graph, h, l2_segments, l3_graph, mu, next_hops, physical_graph, vlan_graph,
    vlan_graphs,
)
from helpers import interface, model_data, ring, router, switch


def test_physical_graph(five_nodes_data):
    """ФВ-4: G has a node per device and an edge per active link."""
    G = physical_graph(parse_model(five_nodes_data))
    assert set(G) == {"v1", "v2", "v3", "v4", "v5"}
    assert G.number_of_edges() == 5
    assert G.nodes["v3"]["platform"] == "routeros"


def test_physical_graph_drops_disabled_link(five_nodes_data):
    """ФВ-4: a link with an administratively down end is inactive, s(e) = 0."""
    interface(five_nodes_data, "v3", "ether2")["enabled"] = False
    G = physical_graph(parse_model(five_nodes_data))
    assert G.number_of_edges() == 4 and not G.has_edge("v3", "v4")


def test_physical_graph_keeps_parallel_links():
    """ФВ-4: G is a multigraph, parallel links are separate edges."""
    data = model_data([switch("a", ["p1", "p2"]), switch("b", ["p1", "p2"])],
                      [("a:p1", "b:p1"), ("a:p2", "b:p2")])
    assert physical_graph(parse_model(data)).number_of_edges("a", "b") == 2


def test_vlan_graph_of_example(five_nodes_data):
    """ФВ-4: G_w by (4.2) contains the four ring links of VLAN 10 and mu = 1."""
    m = parse_model(five_nodes_data)
    assert W(m) == [10]
    G_w = vlan_graph(m, 10)
    assert set(G_w) == V_w(m, 10) == {"v1", "v2", "v3", "v4"}
    assert G_w.number_of_edges() == 4
    assert mu(G_w) == 1


def test_vlan_graph_requires_vlan_on_both_ends(five_nodes_data):
    """ФВ-4: an edge enters G_w only if w is allowed at both ends."""
    five_nodes_data["vlans"].append({"id": 20, "name": "voice"})
    interface(five_nodes_data, "v1", "Ethernet0/1")["vlans"] = [10, 20]
    interface(five_nodes_data, "v3", "ether1")["vlans"] = [20]
    m = parse_model(five_nodes_data)
    assert vlan_graph(m, 20).number_of_edges() == 0
    G10 = vlan_graph(m, 10)
    assert G10.number_of_edges() == 3 and mu(G10) == 0


def test_aggregated_channel_is_one_edge():
    """ФВ-4: members of an aggregated channel are merged, plain parallel links form a cycle."""
    devices = [switch("a", ["p1", "p2"]), switch("b", ["p1", "p2"])]
    plain = model_data(devices, [("a:p1", "b:p1"), ("a:p2", "b:p2")])
    lag = model_data(devices, [("a:p1", "b:p1", {"lag": "po1"}), ("a:p2", "b:p2", {"lag": "po1"})])
    assert mu(vlan_graph(parse_model(plain), 10)) == 1
    G_w = vlan_graph(parse_model(lag), 10)
    assert G_w.number_of_edges() == 1 and mu(G_w) == 0
    (_, _, data), = G_w.edges(data=True)
    assert data["speed"] == 2000 and data["cost"] == 10000


def test_mu_of_ring_and_disconnected_vlan():
    """ФВ-4: mu = |E_w| - |V_w| + kappa(G_w) holds for a ring and for a forest."""
    assert mu(vlan_graph(parse_model(ring(6)), 10)) == 1
    data = ring(4)
    data["devices"] += [switch("x", ["p1"]), switch("y", ["p1"])]
    data["links"].append({"a": "x:p1", "b": "y:p1"})
    assert mu(vlan_graph(parse_model(data), 10)) == 1


def test_l2_segments_of_example(five_nodes_data):
    """ФВ-4: the SVI of v1 and the routed port of v5 behind an access port share a segment."""
    segments = l2_segments(parse_model(five_nodes_data))
    assert [Endpoint("v1", "Vlan10"), Endpoint("v5", "eth1")] in segments
    assert [Endpoint("v5", "lo")] in segments


def test_l3_graph(five_nodes_data):
    """ФВ-4: G_L3 joins nodes whose interfaces share a subnet and a link-layer domain."""
    G_L3 = l3_graph(parse_model(five_nodes_data))
    assert set(G_L3.edges()) == {("v1", "v5")}
    assert G_L3.edges["v1", "v5"]["subnet"] == IPv4Network("10.0.10.0/24")


def test_l3_graph_routed_link():
    """ФВ-4: routed interfaces on the ends of one link are adjacent in G_L3."""
    data = model_data(
        [router("r1", {"e1": "10.0.0.1/30"}), router("r2", {"e1": "10.0.0.2/30"})],
        [("r1:e1", "r2:e1")], vlans=(),
    )
    assert set(l3_graph(parse_model(data)).edges()) == {("r1", "r2")}


def test_next_hop_function(five_nodes_data):
    """ФВ-4: h_d follows static routes to the owner of the next hop, connected prefixes end the path."""
    m = parse_model(five_nodes_data)
    d = IPv4Network("10.0.50.0/24")
    assert D(m) == [d]
    h_d, unresolved = h(m, d)
    assert h_d == {"v1": "v5", "v2": None, "v3": None, "v4": None, "v5": None}
    assert unresolved == {}
    assert set(forwarding_graph(m, d).edges()) == {("v1", "v5")}


def lpm_model(routes):
    return parse_model(model_data(
        [router("r1", {"e1": "10.0.0.1/30", "e2": "10.0.1.1/30"}),
         router("r2", {"e1": "10.0.0.2/30"}),
         router("r3", {"e1": "10.0.1.2/30"})],
        [("r1:e1", "r2:e1"), ("r1:e2", "r3:e1")], vlans=(), routes=routes,
    ))


def test_longest_prefix_match():
    """ФВ-4: the most specific route defines h_d."""
    m = lpm_model([("r1", "0.0.0.0/0", "10.0.0.2"), ("r1", "10.9.0.0/16", "10.0.1.2")])
    assert h(m, IPv4Network("10.9.1.0/24"))[0]["r1"] == "r3"
    assert h(m, IPv4Network("10.8.0.0/24"))[0]["r1"] == "r2"


def test_connected_route_wins_over_equal_static():
    """ФВ-4: a connected prefix of the same length is preferred to a static route."""
    m = lpm_model([("r1", "10.0.1.0/30", "10.0.0.2")])
    assert h(m, IPv4Network("10.0.1.0/30"))[0]["r1"] is None


def test_equal_static_routes_use_lowest_next_hop():
    """ФВ-4: h_d stays a function when two static routes share a prefix."""
    m = lpm_model([("r1", "10.9.0.0/16", "10.0.1.2"), ("r1", "10.9.0.0/16", "10.0.0.2")])
    assert h(m, IPv4Network("10.9.0.0/16"))[0]["r1"] == "r2"


def test_unresolved_next_hop():
    """ФВ-4: a next hop outside the model ends the path and is reported."""
    m = lpm_model([("r1", "10.9.0.0/16", "192.0.2.1")])
    h_d, unresolved = h(m, IPv4Network("10.9.0.0/16"))
    assert h_d["r1"] is None and unresolved == {"r1": IPv4Address("192.0.2.1")}


def test_vlan_graphs_match_vlan_graph(five_nodes_data):
    """ФВ-4: graphs of all VLANs built in one pass equal the graphs built one by one."""
    m = parse_model(five_nodes_data)
    graphs = vlan_graphs(m)
    assert list(graphs) == W(m)
    for w, G_w in graphs.items():
        expected = vlan_graph(m, w)
        assert set(G_w.nodes) == set(expected.nodes)
        assert sorted(G_w.edges(keys=True, data="cost")) == sorted(expected.edges(keys=True, data="cost"))


def test_next_hops_match_h(five_nodes_data):
    """ФВ-4: next hops of all prefixes computed together equal h_d of each prefix."""
    m = parse_model(five_nodes_data)
    prefixes = D(m) + [IPv4Network("10.0.10.0/24")]
    assert next_hops(m, prefixes) == {d: h(m, d) for d in prefixes}
