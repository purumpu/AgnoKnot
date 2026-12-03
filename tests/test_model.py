from ipaddress import IPv4Interface, IPv4Network

import pytest
import yaml

from agnoknot.model import Endpoint, Management, ModelError, load_model, parse_model, read_yaml
from helpers import device, interface


def codes(exc: ModelError) -> set[str]:
    return {i.code for i in exc.issues}


def messages(exc: ModelError) -> str:
    return "\n".join(str(i) for i in exc.issues)


def test_load_five_node_model(five_nodes_path):
    """Devices, interfaces, links, VLANs, addresses, STP and routes are loaded from YAML."""
    m = load_model(five_nodes_path)
    assert set(m.devices) == {"v1", "v2", "v3", "v4", "v5"}
    assert m.control_node == "v1"
    assert len(m.links) == 5
    assert m.vlans[10].stp is True
    assert m.devices["v1"].stp.priority == 4096
    assert m.devices["v1"].stp.root == {10}
    assert m.devices["v5"].stp.mode == "none"
    assert m.devices["v5"].interfaces["eth1"].ipv4 == IPv4Interface("10.0.10.5/24")
    assert m.interface(Endpoint("v4", "ether3")).allowed_vlans == {10}
    assert m.interface(Endpoint("v5", "eth1")).allowed_vlans == frozenset()
    assert m.static_routes[0].prefix == IPv4Network("10.0.50.0/24")
    assert m.services["ntp"] == ["10.255.0.10"]


def test_sigma_follows_device_mode_and_vlan_flag(five_nodes_data):
    """sigma_w(v) is derived from the device STP mode and the VLAN STP flag."""
    m = parse_model(five_nodes_data)
    assert m.sigma(10, "v3") and not m.sigma(10, "v5")
    five_nodes_data["vlans"][0]["stp"] = False
    assert not parse_model(five_nodes_data).sigma(10, "v1")


def test_link_cost_defaults_to_rstp_cost(five_nodes_data):
    """Port cost gamma(e) comes from link speed unless set explicitly."""
    five_nodes_data["links"][0]["speed"] = 10000
    five_nodes_data["links"][1]["stp_cost"] = 7
    m = parse_model(five_nodes_data)
    assert [l.cost for l in m.links[:3]] == [2000, 7, 20000]


def test_directory_is_merged(tmp_path, five_nodes_data):
    """A model split into several YAML files is merged."""
    data = five_nodes_data
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"network": data["network"], "devices": data["devices"][:3]}))
    (tmp_path / "b.yml").write_text(yaml.safe_dump({"devices": data["devices"][3:], "links": data["links"]}))
    (tmp_path / "c.yaml").write_text(yaml.safe_dump({"vlans": data["vlans"]}))
    (tmp_path / "notes.txt").write_text("ignored")
    m = load_model(tmp_path)
    assert len(m.devices) == 5 and len(m.links) == 5


def test_directory_rejects_repeated_section(tmp_path, five_nodes_data):
    """A non-list section defined in two files is an error."""
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"network": five_nodes_data["network"]}))
    (tmp_path / "b.yaml").write_text(yaml.safe_dump({"network": five_nodes_data["network"]}))
    with pytest.raises(ModelError) as exc:
        read_yaml(tmp_path)
    assert codes(exc.value) == {"duplicate"}


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d["devices"][0].pop("platform"), "'platform' is a required property"),
        (lambda d: d["devices"][0].update(platform="junos"), "'junos' is not one of"),
        (lambda d: d["devices"][0]["management"].update(ipv4="10.255.0.11"), "does not match"),
        (lambda d: d["devices"][0]["management"].pop("netmiko"), "'netmiko' is a required property"),
        (lambda d: d["devices"][0]["management"].update(netmiko="linux"), "'cisco_ios' was expected"),
        (lambda d: device(d, "v5")["management"].update(napalm="ios"), "should not be valid"),
        (lambda d: d["devices"][0]["stp"].update(priority=1000), "multiple of 4096"),
        (lambda d: d["vlans"][0].update(id=5000), "5000 is greater than"),
        (lambda d: d["links"][0].update(a="v1"), "does not match"),
        (lambda d: interface(d, "v4", "ether3").pop("vlan"), "'vlan' is a required property"),
        (lambda d: interface(d, "v4", "ether3").update(ipv4="10.0.0.1/24"), "should not be valid"),
        (lambda d: interface(d, "v5", "eth1").update(ipv4="10.0.10.5"), "does not match"),
        (lambda d: d["devices"][0].update(colour="red"), "Additional properties"),
        (lambda d: d.pop("network"), "'network' is a required property"),
    ],
)
def test_schema_violations(five_nodes_data, mutate, fragment):
    """Required fields, types and enumerations are checked by JSON Schema."""
    mutate(five_nodes_data)
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert codes(exc.value) == {"schema"}
    assert fragment in messages(exc.value)


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: device(d, "v2").update(name="v1"), "device name 'v1' is not unique"),
        (lambda d: d["vlans"].append({"id": 10, "name": "dup"}), "VLAN id 10 is not unique"),
        (lambda d: interface(d, "v4", "ether2").update(name="ether1"), "interface 'ether1' is not unique"),
        (lambda d: d["links"].append({"a": "v4:ether3", "b": "v1:Vlan10"}), "endpoint v4:ether3 is used by more"),
    ],
)
def test_identifier_uniqueness(five_nodes_data, mutate, fragment):
    """Device names, VLAN ids, interface names and link endpoints are unique."""
    mutate(five_nodes_data)
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "duplicate" in codes(exc.value)
    assert fragment in messages(exc.value)


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d["network"].update(control_node="v9"), "control node 'v9'"),
        (lambda d: d["links"].append({"a": "v1:Ethernet0/9", "b": "v9:eth0"}), "endpoint v1:Ethernet0/9 does not"),
        (lambda d: d["links"].append({"a": "v1:Vlan10", "b": "v1:Ethernet0/9"}), "to itself"),
        (lambda d: interface(d, "v4", "ether3").update(vlan=20), "undefined VLAN 20"),
        (lambda d: device(d, "v2")["stp"].update(root=[30]), "STP root for undefined VLAN 30"),
        (lambda d: d["static_routes"].append({"device": "v9", "prefix": "0.0.0.0/0", "next_hop": "10.0.0.1"}),
         "unknown device"),
    ],
)
def test_references(five_nodes_data, mutate, fragment):
    """References to devices, interfaces and VLANs resolve."""
    mutate(five_nodes_data)
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert fragment in messages(exc.value)


def test_lag_must_join_one_device_pair(five_nodes_data):
    """Members of an aggregated channel connect the same two devices."""
    five_nodes_data["links"][0]["lag"] = "po1"
    five_nodes_data["links"][1]["lag"] = "po1"
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "aggregated channel po1" in messages(exc.value)


def test_duplicate_interface_address(five_nodes_data):
    """An IP address is assigned to at most one interface."""
    interface(five_nodes_data, "v5", "eth1")["ipv4"] = "10.0.10.1/24"
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert codes(exc.value) == {"address"}
    assert "10.0.10.1 is assigned to v1:Vlan10, v5:eth1" in messages(exc.value)
    assert parse_model(five_nodes_data, check_addresses=False).devices["v5"]


def test_duplicate_management_address(five_nodes_data):
    """Management addresses are unique."""
    device(five_nodes_data, "v2")["management"]["ipv4"] = "10.255.0.11/24"
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "management address 10.255.0.11 is shared by v1, v2" in messages(exc.value)


def test_management_block_loaded(five_nodes_path):
    """Management interface, address and connection drivers are part of the model."""
    m = load_model(five_nodes_path)
    assert m.devices["v3"].management == Management("ether5", IPv4Interface("10.255.0.13/24"),
                                                    "mikrotik_routeros", "ros")
    assert m.devices["v5"].management.napalm is None


def test_device_ports_come_from_its_profile(five_nodes_data):
    """A device takes the ports of its platform profile; the profile must exist and hold every physical port."""
    five_nodes_data["profiles"] = {"iol": {"ports": ["Ethernet0/0", "Ethernet0/1", "Ethernet0/2", "Ethernet0/3"]}}
    device(five_nodes_data, "v1")["profile"] = "iol"
    assert parse_model(five_nodes_data).devices["v1"].ports[-1] == "Ethernet0/3"
    five_nodes_data["profiles"]["iol"]["ports"].remove("Ethernet0/2")
    device(five_nodes_data, "v2")["profile"] = "iol-l2"
    with pytest.raises(ModelError) as err:
        parse_model(five_nodes_data)
    assert "interface Ethernet0/2 is not a port of profile iol" in str(err.value)
    assert "undefined profile 'iol-l2'" in str(err.value)


def test_management_vrf_users_and_domain(five_nodes_data):
    """The management VRF, the domain and the users without secrets are part of the model."""
    five_nodes_data["devices"][0]["management"]["vrf"] = "clab-mgmt"
    five_nodes_data["services"].update(domain="lab", users=["netops"])
    m = parse_model(five_nodes_data)
    assert m.devices[five_nodes_data["devices"][0]["name"]].management.vrf == "clab-mgmt"
    assert m.services["users"] == ["netops"] and m.services["domain"] == "lab"
    five_nodes_data["services"]["users"] = [{"name": "netops", "password": "x"}]
    with pytest.raises(ModelError):
        parse_model(five_nodes_data)


def test_management_interface_is_not_a_data_interface(five_nodes_data):
    """The management interface is not listed among data interfaces."""
    device(five_nodes_data, "v5")["management"]["interface"] = "eth1"
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "management interface eth1 is also a data interface" in messages(exc.value)


def test_management_address_is_host_address(five_nodes_data):
    """The management address is a host address of its subnet."""
    device(five_nodes_data, "v5")["management"]["ipv4"] = "10.255.0.0/24"
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "10.255.0.0/24 is not a host address" in messages(exc.value)


@pytest.mark.parametrize("addr", ["10.0.10.0/24", "10.0.10.255/24"])
def test_network_and_broadcast_addresses_rejected(five_nodes_data, addr):
    """Interface addresses are host addresses of their subnet."""
    interface(five_nodes_data, "v5", "eth1")["ipv4"] = addr
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert "is not a host address" in messages(exc.value)


@pytest.mark.parametrize("field, value", [("prefix", "10.0.50.1/24"), ("prefix", "10.0.300.0/24")])
def test_invalid_route_prefix(five_nodes_data, field, value):
    """Route prefixes are valid network addresses."""
    five_nodes_data["static_routes"][0][field] = value
    with pytest.raises(ModelError) as exc:
        parse_model(five_nodes_data)
    assert codes(exc.value) == {"schema"}
