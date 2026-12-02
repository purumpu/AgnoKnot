"""Model of the working lab topology in inventory/."""

from collections import Counter
from ipaddress import ip_network
from pathlib import Path

import pytest

from agnoknot.model import load_model
from agnoknot.verify import AttrChange, Delta, preflight
from agnoknot.verify.graphs import vlan_graph

INVENTORY = Path(__file__).parent.parent / "inventory"


@pytest.fixture(scope="module")
def lab():
    return load_model(INVENTORY)


def test_lab_composition(lab):
    """ФВ-1: the lab has 2 IOL L3, 2 IOL L2, 2 CHR and 3 FRR nodes."""
    roles = Counter((d.platform, d.role) for d in lab.devices.values())
    assert roles == {
        ("ios", "core"): 2,
        ("ios", "distribution"): 2,
        ("routeros", "distribution"): 1,
        ("routeros", "edge"): 1,
        ("linux", "server"): 1,
        ("linux", "edge"): 1,
        ("linux", "wan"): 1,
    }
    assert all(d.management.ipv4.ip in ip_network("10.255.0.0/24") for d in lab.devices.values())
    assert {d.platform: d.management.netmiko for d in lab.devices.values()} == {
        "ios": "cisco_ios", "routeros": "mikrotik_routeros", "linux": "linux",
    }


def test_lab_passes_verification(lab):
    """ФВ-5, ФВ-6: the lab model is admitted without warnings."""
    report = preflight(lab)
    assert report.valid, report.to_text()
    assert report.warnings == []


def test_lab_distribution_ring(lab):
    """ФВ-5: each VLAN has one ring sw1-sw2-dist1 with root sw1; Po1 counts as one edge."""
    report = preflight(lab)
    for w in (10, 20):
        assert vlan_graph(lab, w).number_of_edges("sw1", "sw2") == 1
        assert report.vlans[w] == {
            "mu": 1,
            "cyclic_nodes": ["dist1", "sw1", "sw2"],
            "roots": ["sw1"],
            "blocked": ["dist1:ether3--sw2:Ethernet1/0"],
        }


def test_lab_critical_links(lab):
    """ФВ-5: single points of failure are the server link and the branch chain."""
    assert preflight(lab).bridges == [
        "br1:ether2--wan1:eth2",
        "core2:Ethernet0/3--vpn1:eth1",
        "dist1:ether4--srv1:eth1",
        "vpn1:eth2--wan1:eth1",
    ]


def test_lab_server_link_down(lab):
    """ФВ-6: shutting the only link to srv1 is blocked by C1 (scenario 1)."""
    delta = Delta(Phi=[AttrChange("interface", device="dist1", interface="ether4", set={"enabled": False})])
    report = preflight(lab, delta)
    assert report.failed() == {"C1"}
    assert report.violations[0].nodes == ("srv1",)


def test_lab_routeros_stp_off(lab):
    """ФВ-6: disabling STP on the RouterOS bridge in the ring is blocked by C2 (scenario 2)."""
    delta = Delta(Phi=[AttrChange("device", device="dist1", set={"stp": {"mode": "none"}})])
    report = preflight(lab, delta)
    assert report.failed() == {"C2"}
    assert {v.vlan for v in report.violations} == {10, 20}
