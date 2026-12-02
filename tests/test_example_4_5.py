"""Five-node example of subsection 4.5 and scenarios 1-5 of table 6.2 of the report."""

from pathlib import Path

import pytest

from agnoknot.model import load_model
from agnoknot.verify import load_delta, preflight
from agnoknot.verify.conditions import V_iso
from agnoknot.verify.graphs import mu, physical_graph, vlan_graph

CHANGES = Path(__file__).parent / "data" / "changes"
NODES = ["v1", "v2", "v3", "v4", "v5"]


@pytest.fixture
def M(five_nodes_path):
    return load_model(five_nodes_path)


def check(M, change):
    return preflight(M, load_delta(CHANGES / f"{change}.yaml"))


def test_adjacency_matrix(M):
    """ФВ-4: G of the example has adjacency matrix (4.16) and mu = 5 - 5 + 1 = 1."""
    G = physical_graph(M)
    A = [[int(G.has_edge(u, v)) for v in NODES] for u in NODES]
    assert A == [
        [0, 1, 1, 0, 0],
        [1, 0, 0, 1, 0],
        [1, 0, 0, 1, 0],
        [0, 1, 1, 0, 1],
        [0, 0, 0, 1, 0],
    ]
    assert mu(G) == 1


def test_base_network_is_admitted(M):
    """ФВ-5, ФВ-6: ring v1-v2-v4-v3 under STP, root v1, (v3, v4) blocked, change admitted."""
    report = preflight(M)
    assert report.valid
    assert mu(vlan_graph(M, 10)) == 1
    assert report.vlans[10]["roots"] == ["v1"]
    assert report.vlans[10]["blocked"] == ["v3:ether2--v4:ether2"]
    assert len(report.vlans[10]["blocked"]) == report.vlans[10]["mu"]
    assert report.warnings == []


def test_stp_off_on_v3_blocks_by_c2(M):
    """ФВ-5, ФВ-6: v3 in V_10^cyc with sigma_10(v3) = 0 violates (4.14), blocked by C2 (scenario 2)."""
    report = check(M, "stp_off_v3")
    assert not report.valid
    assert report.failed() == {"C2"}
    (v,) = report.violations
    assert v.vlan == 10 and v.nodes == ("v3",)


def test_disabling_v4_v5_blocks_by_c1(M):
    """ФВ-5, ФВ-6: with c = v1, r'_15 = 0 and V'_iso = {v5}, blocked by C1 (scenario 1)."""
    report = check(M, "disable_v4_v5")
    assert report.failed() == {"C1"}
    assert report.violations[0].nodes == ("v5",)
    assert V_iso(M) == set()


def test_disabling_v1_v3_admitted_with_bridge_warning(M):
    """ФВ-5, ФВ-6: the graph becomes a tree; three new bridges are reported as warnings."""
    report = check(M, "disable_v1_v3")
    assert report.valid
    assert set(report.bridges) == {
        "v4:ether3--v5:eth1",
        "v1:Ethernet0/1--v2:Ethernet0/1",
        "v2:Ethernet0/2--v4:ether1",
        "v3:ether2--v4:ether2",
    }
    new = {w.links[0] for w in report.warnings if w.kind == "bridge"}
    assert new == {"v1:Ethernet0/1--v2:Ethernet0/1", "v2:Ethernet0/2--v4:ether1", "v3:ether2--v4:ether2"}
    assert [w.kind for w in report.warnings] == ["bridge"] * 3


def test_equal_priorities_warn_about_root(M):
    """ФВ-5: equal priorities elect v1 instead of the designated v2, a warning only (scenario 3)."""
    report = check(M, "root_by_tie")
    assert report.valid
    assert [w.kind for w in report.warnings] == ["stp_root"]
    assert "root bridge is v1, expected v2" in report.warnings[0].message


def test_mutual_static_routes_block_by_c3(M):
    """ФВ-5, ФВ-6: mutual static routes of two nodes are blocked by C3 (scenario 4)."""
    report = check(M, "mutual_routes")
    assert report.failed() == {"C3"}
    assert report.violations[0].prefix == "10.0.70.0/24"


def test_duplicate_address_blocks_by_c4(M):
    """ФВ-5, ФВ-6: an address duplicated on another device is blocked by C4 (scenario 5)."""
    report = check(M, "duplicate_address")
    assert report.failed() == {"C4"}
    assert "10.0.10.1 is assigned to v1:Vlan10, v2:Vlan10" in report.violations[0].message
