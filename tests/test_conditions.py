from agnoknot.model import parse_model
from agnoknot.verify.conditions import V_iso, c1, c2, c3, c4, forwarding_cycle
from helpers import interface, model_data, ring, router


def test_no_isolated_nodes_in_example(five_nodes_data):
    """ФВ-5: every node of the example is reachable from c = v1, C1 holds."""
    m = parse_model(five_nodes_data)
    assert V_iso(m) == set() and c1(m) == []


def test_isolated_node_violates_c1(five_nodes_data):
    """ФВ-5: V_iso by (4.7) lists nodes unreachable from the control node."""
    interface(five_nodes_data, "v5", "eth1")["enabled"] = False
    (v,) = c1(parse_model(five_nodes_data))
    assert v.condition == "C1" and v.nodes == ("v5",)


def test_isolated_segment(five_nodes_data):
    """ФВ-5: an isolated segment of several nodes is reported as a whole."""
    interface(five_nodes_data, "v2", "Ethernet0/2")["enabled"] = False
    interface(five_nodes_data, "v3", "ether2")["enabled"] = False
    assert V_iso(parse_model(five_nodes_data)) == {"v4", "v5"}


def test_c2_reports_vlan_and_nodes():
    """ФВ-5: C2 names the VLAN and the ring nodes without STP."""
    data = ring(4)
    data["devices"][1]["stp"]["mode"] = "none"
    (v,) = c2(parse_model(data))
    assert v.condition == "C2" and v.vlan == 10 and v.nodes == ("s2",)
    assert "s1, s2, s3, s4" in v.message


def test_forwarding_cycle_walk():
    """ФВ-5: a cycle in a functional graph is found by following h_d."""
    assert forwarding_cycle({"a": "b", "b": "c", "c": None}) is None
    assert forwarding_cycle({"a": "b", "b": "c", "c": "b"}) == ["b", "c"]
    assert forwarding_cycle({"x": None, "a": "a"}) == ["a"]


def triangle(routes):
    return parse_model(model_data(
        [router("r1", {"e1": "10.0.0.1/30", "e2": "10.0.2.2/30"}),
         router("r2", {"e1": "10.0.0.2/30", "e2": "10.0.1.1/30"}),
         router("r3", {"e1": "10.0.1.2/30", "e2": "10.0.2.1/30"})],
        [("r1:e1", "r2:e1"), ("r2:e2", "r3:e1"), ("r3:e2", "r1:e2")], vlans=(), routes=routes,
    ))


def test_mutual_static_routes_violate_c3():
    """ФВ-5: two routers pointing at each other for one prefix form a loop (scenario 4)."""
    m = triangle([("r1", "10.9.0.0/24", "10.0.0.2"), ("r2", "10.9.0.0/24", "10.0.0.1")])
    (v,) = c3(m)
    assert v.condition == "C3" and v.prefix == "10.9.0.0/24"
    assert set(v.nodes) == {"r1", "r2"}


def test_three_node_forwarding_loop():
    """ФВ-5: a loop through three routers is detected."""
    m = triangle([("r1", "10.9.0.0/24", "10.0.0.2"), ("r2", "10.9.0.0/24", "10.0.1.2"),
                  ("r3", "10.9.0.0/24", "10.0.2.2")])
    (v,) = c3(m)
    assert set(v.nodes) == {"r1", "r2", "r3"}


def test_loop_through_default_route():
    """ФВ-5: a default route can close a loop with a more specific route."""
    m = triangle([("r1", "0.0.0.0/0", "10.0.0.2"), ("r2", "10.9.0.0/24", "10.0.0.1")])
    (v,) = c3(m)
    assert v.prefix == "10.9.0.0/24"


def test_route_chain_without_loop():
    """ФВ-5: a chain that ends at a connected prefix satisfies C3."""
    m = triangle([("r1", "10.0.1.0/30", "10.0.0.2"), ("r3", "10.0.0.0/30", "10.0.1.1")])
    assert c3(m) == []


def test_c4_holds_for_example(five_nodes_data):
    """ФВ-5: consistent and unique addresses satisfy C4."""
    assert c4(parse_model(five_nodes_data)) == []


def test_duplicate_address_violates_c4(five_nodes_data):
    """ФВ-5: one address on two devices violates C4 (scenario 5)."""
    interface(five_nodes_data, "v5", "lo")["ipv4"] = "10.0.10.1/24"
    violations = c4(parse_model(five_nodes_data, check_addresses=False))
    assert any("10.0.10.1 is assigned to v1:Vlan10, v5:lo" in v.message for v in violations)
    assert {v.condition for v in violations} == {"C4"}


def test_subnet_mismatch_on_segment_violates_c4(five_nodes_data):
    """ФВ-5: addresses at the ends of one segment belong to one subnet."""
    interface(five_nodes_data, "v5", "eth1")["ipv4"] = "10.0.11.5/24"
    (v,) = c4(parse_model(five_nodes_data))
    assert v.nodes == ("v1", "v5")
    assert "10.0.10.0/24: v1:Vlan10; 10.0.11.0/24: v5:eth1" in v.message


def test_subnet_mismatch_on_routed_link():
    """ФВ-5: routed ends of one link with different prefixes violate C4."""
    m = parse_model(model_data(
        [router("r1", {"e1": "10.0.0.1/30"}), router("r2", {"e1": "10.0.0.6/30"})],
        [("r1:e1", "r2:e1")], vlans=(),
    ))
    assert [v.condition for v in c4(m)] == ["C4"]
