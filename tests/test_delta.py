import copy

import pytest
import yaml

from agnoknot.model import parse_model
from agnoknot.verify import AttrChange, Delta, DeltaError, apply_delta, diff, load_delta
from helpers import device, interface


def test_load_delta(tmp_path):
    """Delta = (E+, E-, Phi) is read from YAML."""
    path = tmp_path / "change.yaml"
    path.write_text(yaml.safe_dump({
        "links_added": [{"a": "v1:Ethernet0/3", "b": "v4:ether4"}],
        "links_removed": [{"a": "v4:ether3", "b": "v5:eth1"}],
        "attributes": [
            {"device": "v3", "set": {"stp": {"mode": "none"}}},
            {"device": "v4", "interface": "ether3", "set": {"enabled": False}},
            {"vlan": 20, "set": {"name": "voice"}},
            {"route": {"device": "v1", "prefix": "10.9.0.0/24", "next_hop": "10.0.10.5"}, "remove": True},
            {"section": "network", "set": {"control_node": "v2"}},
        ],
    }))
    delta = load_delta(path)
    assert len(delta.E_plus) == 1 and len(delta.E_minus) == 1
    assert [a.kind for a in delta.Phi] == ["device", "interface", "vlan", "route", "network"]


def test_delta_rejects_unknown_sections():
    """Malformed change descriptions are rejected."""
    with pytest.raises(DeltaError):
        Delta.from_dict({"links_changed": []})
    with pytest.raises(DeltaError):
        Delta.from_dict({"attributes": [{"set": {"x": 1}}]})


def test_apply_does_not_modify_current(five_nodes_data):
    """The current model stays intact when Delta is applied."""
    before = copy.deepcopy(five_nodes_data)
    apply_delta(five_nodes_data, Delta(E_minus=[{"a": "v4:ether3", "b": "v5:eth1"}]))
    assert five_nodes_data == before


def test_apply_links(five_nodes_data):
    """E- removes links in either orientation, E+ adds them."""
    target = apply_delta(five_nodes_data, Delta(
        E_minus=[{"a": "v5:eth1", "b": "v4:ether3"}],
        E_plus=[{"a": "v1:Vlan10", "b": "v5:lo"}],
    ))
    assert {"a": "v4:ether3", "b": "v5:eth1"} not in target["links"]
    assert target["links"][-1] == {"a": "v1:Vlan10", "b": "v5:lo"}


@pytest.mark.parametrize("delta", [
    Delta(E_minus=[{"a": "v1:Vlan10", "b": "v5:lo"}]),
    Delta(E_plus=[{"a": "v2:Ethernet0/1", "b": "v1:Ethernet0/1"}]),
    Delta(Phi=[AttrChange("interface", device="v9", interface="e0", set={"enabled": False})]),
    Delta(Phi=[AttrChange("vlan", vlan=30, remove=True)]),
    Delta(Phi=[AttrChange("route", route={"device": "v1", "prefix": "0.0.0.0/0", "next_hop": "1.1.1.1"},
                          remove=True)]),
])
def test_apply_rejects_inconsistent_delta(five_nodes_data, delta):
    """Delta that refers to missing or existing objects inconsistently is an error."""
    with pytest.raises(DeltaError):
        apply_delta(five_nodes_data, delta)


def test_apply_attributes(five_nodes_data):
    """Phi updates, creates and removes devices, interfaces, VLANs, routes and sections."""
    route = {"device": "v1", "prefix": "10.0.50.0/24", "next_hop": "10.0.10.5"}
    target = apply_delta(five_nodes_data, Delta(Phi=[
        AttrChange("device", device="v3", set={"stp": {"mode": "none"}}),
        AttrChange("interface", device="v4", interface="ether3",
                   set={"mode": "trunk", "vlans": [10, 20]}, unset=["vlan"]),
        AttrChange("interface", device="v5", interface="eth2", set={"mode": "routed"}),
        AttrChange("vlan", vlan=20, set={"name": "voice", "stp": True}),
        AttrChange("route", route=route, remove=True),
        AttrChange("network", set={"name": "renamed"}),
    ]))
    assert device(target, "v3")["stp"] == {"mode": "none", "priority": 32768, "bridge_mac": "00:00:00:00:00:03"}
    assert interface(target, "v4", "ether3") == {"name": "ether3", "mode": "trunk", "vlans": [10, 20]}
    assert interface(target, "v5", "eth2") == {"name": "eth2", "mode": "routed"}
    assert {"id": 20, "name": "voice", "stp": True} in target["vlans"]
    assert target["static_routes"] == []
    assert target["network"] == {"name": "renamed", "control_node": "v1"}
    parse_model(target)


def normalized(data):
    m = parse_model(data)
    return (
        m.name, m.control_node, m.devices, sorted(map(str, m.links)),
        {str(l): (l.lag, l.speed, l.stp_cost) for l in m.links},
        m.vlans, sorted(map(repr, m.static_routes)), m.services,
    )


def test_diff_round_trip(five_nodes_data):
    """Delta computed from two model versions turns the old one into the new one."""
    new = copy.deepcopy(five_nodes_data)
    device(new, "v3")["stp"] = {"mode": "rstp", "priority": 4096}
    device(new, "v2")["stp"].pop("bridge_mac")
    interface(new, "v4", "ether3").update(mode="trunk", vlans=[10, 20])
    interface(new, "v4", "ether3").pop("vlan")
    device(new, "v5")["interfaces"] = [i for i in device(new, "v5")["interfaces"] if i["name"] != "lo"]
    device(new, "v5")["interfaces"].append({"name": "eth2", "mode": "routed", "ipv4": "10.0.60.1/24"})
    new["vlans"].append({"id": 20, "name": "voice"})
    new["links"][0]["speed"] = 10000
    new["links"].pop(4)
    new["links"].append({"a": "v5:eth1", "b": "v1:Vlan10"})
    new["static_routes"] = [{"device": "v1", "prefix": "10.0.60.0/24", "next_hop": "10.0.10.5"}]
    new["network"]["control_node"] = "v2"
    new["profiles"] = {"iol": {"ports": ["Ethernet0/0", "Ethernet0/1", "Ethernet0/2", "Ethernet0/3"]}}
    device(new, "v1")["profile"] = "iol"
    new["devices"].append({"name": "v6", "platform": "linux", "role": "server",
                           "interfaces": [{"name": "eth0", "mode": "routed"}]})

    delta = diff(five_nodes_data, new)
    assert normalized(apply_delta(five_nodes_data, delta)) == normalized(new)
    assert not diff(new, new)


def test_diff_removes_device(five_nodes_data):
    """Removing a device yields its links in E- and a removal in Phi."""
    new = copy.deepcopy(five_nodes_data)
    new["devices"] = [d for d in new["devices"] if d["name"] != "v5"]
    new["links"].pop(4)
    new["static_routes"] = []
    delta = diff(five_nodes_data, new)
    assert delta.E_minus == [{"a": "v4:ether3", "b": "v5:eth1"}]
    assert AttrChange("device", device="v5", remove=True) in delta.Phi
    assert normalized(apply_delta(five_nodes_data, delta)) == normalized(new)
