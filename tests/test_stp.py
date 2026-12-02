import networkx as nx
import pytest

from agnoknot.model import parse_model
from agnoknot.verify.graphs import mu, physical_graph, vlan_graph
from agnoknot.verify.stp import B, E_cyc, V_cyc, b, rings, spanning_tree, stp_warnings, violations_4_14
from helpers import device, model_data, ring, switch


def tree_of(data, w=10):
    m = parse_model(data)
    G_w = vlan_graph(m, w)
    return m, G_w, spanning_tree(m, w, G_w)


def test_bridge_identifier(five_nodes_data):
    """ФВ-5: b(v) = (pi(v), MAC(v)), the name replaces a missing MAC."""
    m = parse_model(five_nodes_data)
    assert b(m, "v1") == (4096, "00:00:00:00:00:01")
    assert b(m, "v5") == (32768, "v5")


def test_bridges_of_example(five_nodes_data):
    """ФВ-5: the only critical link of the example is (v4, v5)."""
    assert B(physical_graph(parse_model(five_nodes_data))) == {"v4:ether3--v5:eth1"}


def test_cyclic_edges_and_nodes():
    """ФВ-5: E_w^cyc and V_w^cyc by (4.10) exclude bridges of G_w."""
    data = ring(4)
    data["devices"].append(switch("tail", ["p1"], mode="none"))
    data["devices"][0]["interfaces"].append({"name": "p3", "mode": "trunk", "vlans": [10]})
    data["links"].append({"a": "s1:p3", "b": "tail:p1"})
    G_w = vlan_graph(parse_model(data), 10)
    assert len(E_cyc(G_w)) == 4
    assert V_cyc(G_w) == {"s1", "s2", "s3", "s4"}
    assert [sorted(r) for r in rings(G_w)] == [["s1", "s2", "s3", "s4"]]


def test_spanning_tree_of_example(five_nodes_data):
    """ФВ-5: root v1 by (4.11), v4 reaches it through v2, link (v3, v4) is blocked."""
    m, G_w, tree = tree_of(five_nodes_data)
    assert tree.roots == ["v1"]
    assert tree.delta == {"v1": 0, "v2": 20000, "v3": 20000, "v4": 40000}
    assert tree.blocked == {"v3:ether2--v4:ether2"}
    assert len(tree.blocked) == mu(G_w)


def test_equal_cost_tie_prefers_lower_bridge_id(five_nodes_data):
    """ФВ-5: with equal root path costs the neighbour with the lower bridge id wins."""
    device(five_nodes_data, "v3")["stp"]["bridge_mac"] = "00:00:00:00:00:00"
    _, _, tree = tree_of(five_nodes_data)
    assert tree.blocked == {"v2:Ethernet0/2--v4:ether1"}


def test_lower_cost_path_wins(five_nodes_data):
    """ФВ-5: delta(v) by (4.12) follows the cheapest path to the root."""
    five_nodes_data["links"][0]["stp_cost"] = 100000
    _, _, tree = tree_of(five_nodes_data)
    assert tree.delta["v2"] == 60000
    assert tree.blocked == {"v1:Ethernet0/1--v2:Ethernet0/1"}


def test_root_per_component():
    """ФВ-5: a disconnected STP domain has one root per component."""
    data = ring(3)
    data["devices"] += [switch("x", ["p1"], priority=4096), switch("y", ["p1"])]
    data["links"].append({"a": "x:p1", "b": "y:p1"})
    _, _, tree = tree_of(data)
    assert tree.roots == ["x", "s1"]


@pytest.mark.parametrize("seed", range(20))
def test_blocked_count_equals_mu(seed):
    """ФВ-5: with STP on all nodes |E_w minus T_w| = mu(G_w), formula (4.13)."""
    g = nx.gnm_random_graph(12, 20, seed=seed)
    devices = [switch(f"n{v}", [f"p{u}" for u in g[v]], priority=4096 * (v % 3)) for v in g]
    links = [(f"n{u}:p{v}", f"n{v}:p{u}") for u, v in g.edges()]
    data = model_data(devices, links)
    data["devices"][0]["interfaces"] += [{"name": "x1", "mode": "trunk", "vlans": [10]},
                                         {"name": "x2", "mode": "trunk", "vlans": [10]}]
    data["devices"][1]["interfaces"] += [{"name": "x1", "mode": "trunk", "vlans": [10]},
                                         {"name": "x2", "mode": "trunk", "vlans": [10]}]
    data["links"] += [{"a": "n0:x1", "b": "n1:x1"}, {"a": "n0:x2", "b": "n1:x2"}]
    _, G_w, tree = tree_of(data)
    assert len(tree.blocked) == mu(G_w)
    assert len(tree.T_w) == G_w.number_of_nodes() - nx.number_connected_components(G_w)


def test_ring_node_without_stp_violates_4_14():
    """ФВ-5: a ring node with sigma_w(v) = 0 violates condition (4.14)."""
    data = ring(4)
    data["devices"][2]["stp"]["mode"] = "none"
    m = parse_model(data)
    assert violations_4_14(m, 10, vlan_graph(m, 10)) == {"s3"}


def test_node_outside_ring_may_run_without_stp():
    """ФВ-5: nodes outside V_w^cyc need no STP."""
    data = ring(3)
    data["devices"].append(switch("tail", ["p1"], mode="none"))
    data["devices"][0]["interfaces"].append({"name": "p3", "mode": "trunk", "vlans": [10]})
    data["links"].append({"a": "s1:p3", "b": "tail:p1"})
    m = parse_model(data)
    assert violations_4_14(m, 10, vlan_graph(m, 10)) == set()


def test_vlan_without_stp_flag_violates_4_14():
    """ФВ-5: a VLAN excluded from STP leaves its rings unprotected."""
    data = ring(3)
    data["vlans"][0]["stp"] = False
    m = parse_model(data)
    assert violations_4_14(m, 10, vlan_graph(m, 10)) == {"s1", "s2", "s3"}


def test_parallel_links_need_stp_unless_aggregated():
    """ФВ-5: plain parallel links form a ring, an aggregated channel does not."""
    devices = [switch("a", ["p1", "p2"], mode="none"), switch("b", ["p1", "p2"], mode="none")]
    plain = parse_model(model_data(devices, [("a:p1", "b:p1"), ("a:p2", "b:p2")]))
    lag = parse_model(model_data(devices, [("a:p1", "b:p1", {"lag": "po1"}), ("a:p2", "b:p2", {"lag": "po1"})]))
    assert violations_4_14(plain, 10, vlan_graph(plain, 10)) == {"a", "b"}
    assert violations_4_14(lag, 10, vlan_graph(lag, 10)) == set()


def warnings_of(data, w=10):
    m, G_w, tree = tree_of(data, w)
    return stp_warnings(m, w, G_w, tree)


def test_no_warnings_for_example(five_nodes_data):
    """ФВ-5: the example (designated root v1, MSTP with RSTP) gives no STP warnings."""
    assert warnings_of(five_nodes_data) == []


def test_unexpected_root_warning(five_nodes_data):
    """ФВ-5: equal priorities make another bridge the root; a warning names it (scenario 3)."""
    device(five_nodes_data, "v1")["stp"]["priority"] = 32768
    device(five_nodes_data, "v1")["stp"]["bridge_mac"] = "00:00:00:00:00:09"
    found = warnings_of(five_nodes_data)
    assert [f["kind"] for f in found] == ["stp_root"]
    assert "root bridge is v2, expected v1" in found[0]["message"]


def test_mixed_modes_warning(five_nodes_data):
    """ФВ-5: PVST+ and RSTP in one ring give a warning."""
    device(five_nodes_data, "v1")["stp"]["mode"] = "pvst"
    device(five_nodes_data, "v2")["stp"]["mode"] = "pvst"
    found = warnings_of(five_nodes_data)
    assert [f["kind"] for f in found] == ["stp_mode"]
    assert "pvst, rstp" in found[0]["message"]


def test_blocked_faster_link_warning(five_nodes_data):
    """ФВ-5: a blocked link faster than an active one in the same ring gives a warning."""
    five_nodes_data["links"][3]["speed"] = 10000
    five_nodes_data["links"][3]["stp_cost"] = 20000
    found = warnings_of(five_nodes_data)
    assert [f["kind"] for f in found] == ["stp_blocked_bandwidth"]
    assert found[0]["links"] == ["v3:ether2--v4:ether2"]
