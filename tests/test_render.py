"""Generation of configurations from the vendor-neutral model."""

from ipaddress import IPv4Interface
from pathlib import Path

import pytest

from agnoknot.model import load_model, parse_model
from agnoknot.render import RenderError, device_context, render_all, render_device
from agnoknot.render.generate import hex_number, netmask, ros_value, vlan_list
from helpers import device, interface, model_data, switch


ROOT = Path(__file__).parent.parent


def lines(text: str) -> list[str]:
    return text.splitlines()


@pytest.fixture
def five(five_nodes_data):
    return parse_model(five_nodes_data)


@pytest.mark.parametrize("vlans, text", [([20, 10], "10,20"), ([12, 10, 11, 20], "10-12,20"), ([5], "5")])
def test_vlan_list(vlans, text):
    """VLAN lists are written with ranges."""
    assert vlan_list(vlans) == text


def test_shared_filters():
    """Masks, hexadecimal priority and quoted RouterOS values."""
    assert netmask(IPv4Interface("10.0.13.1/30")) == "255.255.255.252"
    assert hex_number(4096) == "0x1000"
    assert ros_value("ether3") == "ether3"
    assert ros_value('branch "A" LAN') == '"branch \\"A\\" LAN"'


def test_context_is_the_same_for_every_platform(five):
    """All templates receive the same vendor-neutral structure."""
    keys = {name: set(device_context(five, name)) for name in five.devices}
    assert len({frozenset(k) for k in keys.values()}) == 1


def test_context_vlan_membership(five):
    """VLAN membership of trunk, access and SVI ports is derived from the model."""
    assert device_context(five, "v4")["vlans"] == [
        {"id": 10, "name": "users", "tagged": ["ether1", "ether2"], "untagged": ["ether3"], "svi": None},
    ]
    assert device_context(five, "v1")["vlans"][0]["svi"] == "Vlan10"
    assert device_context(five, "v5")["switching"] is False


def test_ios_l3(five):
    """Cisco IOS: hostname, masks in dotted form and services."""
    text = render_device(five, "v1")
    assert "hostname v1" in text
    assert " ip address 10.0.10.1 255.255.255.0" in lines(text)
    assert "ntp server 10.255.0.10" in lines(text)
    assert lines(text)[-1] == "end"


def test_ios_l2_with_channel():
    """Cisco IOS switch: VLANs, STP, trunks and an aggregated channel."""
    a = switch("a", ["Ethernet0/1", "Ethernet0/2", "Ethernet0/3"], mode="mstp", priority=4096, vlans=(10, 11))
    a["platform"] = "ios"
    interface({"devices": [a]}, "a", "Ethernet0/3").update(mode="access", vlan=10, enabled=False)
    del interface({"devices": [a]}, "a", "Ethernet0/3")["vlans"]
    b = switch("b", ["p1", "p2"], vlans=(10, 11))
    data = model_data([a, b], [("a:Ethernet0/1", "b:p1", {"lag": "Po7"}), ("a:Ethernet0/2", "b:p2", {"lag": "Po7"})],
                      vlans=(10, 11))
    text = render_device(parse_model(data), "a")
    assert "spanning-tree mode mst\nspanning-tree extend system-id\nspanning-tree mst 0 priority 4096" in text
    assert "vlan 10\n name v10\n!\nvlan 11\n name v11" in text
    assert ("interface Port-channel7\n switchport trunk allowed vlan 10-11\n"
            " switchport trunk encapsulation dot1q\n switchport mode trunk\n!") in text
    assert " channel-group 7 mode active" in lines(text)
    assert ("interface Ethernet0/3\n switchport access vlan 10\n switchport mode access\n shutdown\n!") in text


@pytest.mark.parametrize("mode, expected", [
    ("rstp", "spanning-tree vlan 10 priority 8192"),
    ("none", "no spanning-tree vlan 10"),
])
def test_ios_per_vlan_stp(mode, expected):
    """Cisco IOS per-VLAN STP priority or STP switched off."""
    s = switch("s", ["Ethernet0/1"], mode=mode, priority=8192)
    s["platform"] = "ios"
    s["interfaces"].append({"name": "Ethernet0/2", "mode": "routed", "ipv4": "10.0.0.1/30"})
    text = render_device(parse_model(model_data([s], [])), "s")
    assert expected in lines(text)
    assert "interface Ethernet0/2\n no switchport\n ip address 10.0.0.1 255.255.255.252" in text


def test_routeros_bridge(five_nodes_data):
    """RouterOS 7: VLAN-filtering bridge, ports, VLAN table, SVI and hexadecimal STP priority."""
    device(five_nodes_data, "v4")["stp"]["priority"] = 4096
    device(five_nodes_data, "v4")["interfaces"].append({"name": "vlan10", "mode": "svi", "vlan": 10,
                                                        "ipv4": "10.0.10.4/24", "description": "users gw"})
    interface(five_nodes_data, "v4", "ether2")["enabled"] = False
    text = render_device(parse_model(five_nodes_data), "v4")
    assert lines(text) == [
        "/system identity set name=v4",
        "/interface bridge add name=bridge1 vlan-filtering=yes priority=0x1000",
        "/interface ethernet set [ find default-name=ether2 ] disabled=yes",
        '/interface vlan add interface=bridge1 name=vlan10 vlan-id=10 comment="users gw"',
        "/interface bridge port add bridge=bridge1 interface=ether1 frame-types=admit-only-vlan-tagged",
        "/interface bridge port add bridge=bridge1 interface=ether2 frame-types=admit-only-vlan-tagged",
        "/interface bridge port add bridge=bridge1 interface=ether3 pvid=10 "
        "frame-types=admit-only-untagged-and-priority-tagged",
        "/interface bridge vlan add bridge=bridge1 vlan-ids=10 tagged=bridge1,ether1,ether2 untagged=ether3",
        "/ip address add address=10.0.10.4/24 interface=vlan10",
        "/system ntp client set enabled=yes",
        "/system ntp client servers add address=10.255.0.10",
    ]


def test_only_values_other_than_the_defaults_of_the_images_are_rendered(five_nodes_data):
    """RouterOS export omits protocol-mode=rstp; IOS XE 26.2 runs only SSH version 2 and does not show it."""
    device(five_nodes_data, "v4")["stp"]["mode"] = "mstp"
    assert "/interface bridge add name=bridge1 vlan-filtering=yes protocol-mode=mstp" in lines(
        render_device(parse_model(five_nodes_data), "v4"))
    model = load_model(ROOT / "inventory")
    assert model.services["ssh"]["version"] == 2 and "ip ssh version" not in render_device(model, "core1")
    model.services["ssh"] = {"version": 1}
    with pytest.raises(RenderError, match="SSH version 1 is not supported"):
        render_device(model, "core1")


def test_routeros_bonding():
    """RouterOS 7: an aggregated channel becomes a bonding interface in the bridge."""
    a, b = switch("a", ["ether2", "ether3"]), switch("b", ["ether2", "ether3"])
    for itf in a["interfaces"]:
        itf.update(mode="access", vlan=10)
        del itf["vlans"]
    data = model_data([a, b], [("a:ether2", "b:ether2", {"lag": "bond1"}), ("a:ether3", "b:ether3", {"lag": "bond1"})])
    text = render_device(parse_model(data), "a")
    assert "/interface bonding add name=bond1 mode=802.3ad slaves=ether2,ether3" in lines(text)
    assert ("/interface bridge port add bridge=bridge1 interface=bond1 pvid=10 "
            "frame-types=admit-only-untagged-and-priority-tagged") in lines(text)
    assert "/interface bridge vlan add bridge=bridge1 vlan-ids=10 untagged=bond1" in lines(text)
    assert "interface=ether2" not in text


def test_ios_base_configuration_and_management_vrf(five_nodes_data):
    """Cisco IOS: users with placeholders for secrets, SSH only on vty, no HTTPS server, services in the VRF."""
    device(five_nodes_data, "v1")["management"]["vrf"] = "clab-mgmt"
    five_nodes_data["services"].update(domain="lab", users=["netops"], dns=["10.255.0.10"], syslog=["10.255.0.10"])
    text = lines(render_device(parse_model(five_nodes_data), "v1"))
    for line in [
        "ip domain name lab",
        "ip name-server vrf clab-mgmt 10.255.0.10",
        "username netops privilege 15 secret <from-vault>",
        "no ip http secure-server",
        "  key-hash ssh-rsa <from-vault>",
        "logging host 10.255.0.10 vrf clab-mgmt",
        "ntp server vrf clab-mgmt 10.255.0.10",
    ]:
        assert line in text
    vty = text.index("line vty 0 4")
    assert text[vty + 1:vty + 3] == [" login local", " transport input ssh"]
    archive = text.index("archive")
    assert text[archive + 1:archive + 3] == [" path unix:agnoknot", " maximum 5"]


def test_unused_ports_are_shut_down(five_nodes_data):
    """Ports of the platform profile outside the model and outside management are shut down and marked."""
    five_nodes_data["profiles"] = {
        "iol": {"ports": ["Ethernet0/0", "Ethernet0/1", "Ethernet0/2", "Ethernet0/3"]},
        "chr": {"ports": ["ether1", "ether2", "ether3", "ether4", "ether5", "ether6"]},
        "frr": {"ports": ["eth0", "eth1", "eth2", "lo"]},
    }
    for name, profile in [("v1", "iol"), ("v3", "chr"), ("v5", "frr")]:
        device(five_nodes_data, name)["profile"] = profile
    model = parse_model(five_nodes_data)
    ios = render_device(model, "v1")
    unused = [p for p in model.devices["v1"].ports if p not in model.devices["v1"].interfaces and p != "Ethernet0/0"]
    assert unused
    for port in unused:
        assert f"interface {port}\n description unused\n shutdown\n" in ios
    assert "interface Ethernet0/0" not in ios
    assert "/interface ethernet set [ find default-name=ether6 ] comment=unused disabled=yes" in lines(
        render_device(model, "v3"))
    assert "interface eth2\n description unused\n shutdown\nexit\n" in render_device(model, "v5")


def test_routeros_services_in_management_vrf(five_nodes_data):
    """RouterOS 7: device services listen and management services connect through the management VRF."""
    device(five_nodes_data, "v3")["management"]["vrf"] = "mgmt"
    five_nodes_data["services"].update(dns=["10.255.0.10"], syslog=["10.255.0.10"])
    text = lines(render_device(parse_model(five_nodes_data), "v3"))
    for line in [
        "/ip service set ssh vrf=mgmt",
        "/snmp set vrf=mgmt",
        "/ip dns set servers=10.255.0.10 vrf=mgmt",
        "/system ntp client set enabled=yes vrf=mgmt",
        "/system ntp client servers add address=10.255.0.10",
        "/system logging action add name=remote1 target=remote remote=10.255.0.10 vrf=mgmt",
    ]:
        assert line in text


def test_routeros_router(five_nodes_data):
    """RouterOS 7: addresses with prefix length, routes and services."""
    five_nodes_data["services"] = {"dns": ["10.255.0.10"], "syslog": ["10.255.0.10", "10.255.0.20"],
                                   "banner": "Authorized access only"}
    five_nodes_data["static_routes"].append({"device": "v3", "prefix": "10.0.60.0/24", "next_hop": "10.0.10.5"})
    text = render_device(parse_model(five_nodes_data), "v3")
    for line in [
        "/ip route add dst-address=10.0.60.0/24 gateway=10.0.10.5",
        "/ip dns set servers=10.255.0.10",
        "/system logging action add name=remote2 target=remote remote=10.255.0.20",
        "/system logging add action=remote2 topics=info",
        '/system note set note="Authorized access only"',
    ]:
        assert line in lines(text)


def test_frr(five_nodes_data):
    """Linux with FRR: frr.conf with hostname, addresses, shutdown and static routes."""
    interface(five_nodes_data, "v5", "lo")["enabled"] = False
    interface(five_nodes_data, "v5", "eth1")["description"] = "to v4"
    five_nodes_data["static_routes"].append({"device": "v5", "prefix": "0.0.0.0/0", "next_hop": "10.0.10.1"})
    text = render_device(parse_model(five_nodes_data), "v5")
    assert lines(text) == [
        "frr defaults traditional",
        "hostname v5",
        "!",
        "ip route 0.0.0.0/0 10.0.10.1",
        "!",
        "interface eth1",
        " description to v4",
        " ip address 10.0.10.5/24",
        "exit",
        "!",
        "interface lo",
        " ip address 10.0.50.1/24",
        " shutdown",
        "exit",
        "!",
        "end",
    ]


def test_render_all(five):
    """Every device of the model gets a configuration."""
    configs = render_all(five)
    assert list(configs) == ["v1", "v2", "v3", "v4", "v5"]
    assert all(text.endswith("\n") for text in configs.values())


def test_frr_rejects_switching(five_nodes_data):
    """VLANs and STP cannot be expressed in frr.conf."""
    device(five_nodes_data, "v5")["stp"] = {"mode": "rstp"}
    with pytest.raises(RenderError, match="not supported on Linux"):
        render_device(parse_model(five_nodes_data), "v5")


def test_routeros_rejects_pvst(five_nodes_data):
    """RouterOS has no per-VLAN spanning tree."""
    device(five_nodes_data, "v3")["stp"]["mode"] = "pvst"
    with pytest.raises(RenderError, match="pvst is not supported on RouterOS"):
        render_device(parse_model(five_nodes_data), "v3")


@pytest.mark.parametrize("lag, second_vlans, message", [
    ("Po1", [10, 20], "different port settings"),
    ("uplink", [10], "must end with a number"),
])
def test_channel_errors(lag, second_vlans, message):
    """Channel members share settings and the channel name carries its number."""
    a = switch("a", ["p1", "p2"], vlans=(10, 20))
    a["interfaces"][1]["vlans"] = second_vlans
    a["interfaces"][0]["vlans"] = [10]
    b = switch("b", ["p1", "p2"], vlans=(10, 20))
    data = model_data([a, b], [("a:p1", "b:p1", {"lag": lag}), ("a:p2", "b:p2", {"lag": lag})], vlans=(10, 20))
    with pytest.raises(RenderError, match=message):
        render_device(parse_model(data), "a")

