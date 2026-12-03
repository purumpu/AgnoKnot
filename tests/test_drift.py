"""Normalization and comparison of current and intended configurations."""

from pathlib import Path

import pytest

from agnoknot.drift import compare, management_vrf, mask_secrets, normalize, section

RUNNING = Path(__file__).parent / "data" / "running"
GOLDEN = Path(__file__).parent / "golden"

SAMPLES = [
    ("core1", "core1.cfg", "ios", "Ethernet0/0"),
    ("dist1", "dist1.rsc", "routeros", "ether1"),
    ("wan1", "wan1.cfg", "linux", "eth0"),
]


def load(device: str, sample: str) -> tuple[str, str]:
    return (RUNNING / sample).read_text(), (GOLDEN / f"{device}.cfg").read_text()


@pytest.mark.parametrize("device, sample, platform, mgmt", SAMPLES)
def test_device_output_matches_intended(device, sample, platform, mgmt):
    """ФВ-12: headers, timestamps, counters, argument order and the management interface are ignored."""
    current, intended = load(device, sample)
    result = compare(current, intended, platform, device, mgmt)
    assert result.in_sync, result.to_text()
    assert result.delta == 0
    assert result.to_text() == f"{device}: in sync"


@pytest.mark.parametrize("device, sample, platform, mgmt", SAMPLES)
def test_management_interface_is_compared_when_not_excluded(device, sample, platform, mgmt):
    """ФВ-12: only the management interface named by the model is filtered out."""
    current, intended = load(device, sample)
    assert not compare(current, intended, platform, device).in_sync


def test_ios_drift():
    """ФВ-8, ФВ-11: a manual change shows as L+ and L- with its section and drift degree."""
    current, intended = load("core1", "core1.cfg")
    current = current.replace(" description core2\n", " description temporary\n")
    current = current.replace("logging host", "snmp-server community example RW\nlogging host")
    result = compare(current, intended, "ios", "core1", "Ethernet0/0")
    assert result.L_plus == ["interface Ethernet0/1 > description temporary", "snmp-server community <masked> RW"]
    assert result.L_minus == ["interface Ethernet0/1 > description core2"]
    assert result.delta == pytest.approx(3 / result.L_ref)
    assert "-interface Ethernet0/1 > description temporary" in result.diff
    assert "+interface Ethernet0/1 > description core2" in result.diff
    assert result.to_text().startswith("core1: +2 -1 delta=")
    assert "example" not in result.to_text()


def test_ios_shutdown_is_drift():
    """ФВ-12: 'no shutdown' is implicit on IOS, but a shut interface is a difference."""
    current, intended = load("core1", "core1.cfg")
    current = current.replace(" ip address 10.0.0.1 255.255.255.252\n", " ip address 10.0.0.1 255.255.255.252\n shutdown\n")
    assert compare(current, intended, "ios", "core1", "Ethernet0/0").L_plus == ["interface Ethernet0/1 > shutdown"]


def test_routeros_drift():
    """ФВ-8, ФВ-11: RouterOS lines are compared regardless of order and line continuation."""
    current, intended = load("dist1", "dist1.rsc")
    current = current.replace("set servers=10.255.0.10", "set allow-remote-requests=yes servers=10.255.0.10")
    result = compare(current, intended, "routeros", "dist1", "ether1")
    assert result.L_plus == ["/ip dns set allow-remote-requests=yes servers=10.255.0.10"]
    assert result.L_minus == ["/ip dns set servers=10.255.0.10"]


def test_frr_drift():
    """ФВ-8, ФВ-11: a missing static route on FRR is reported in L-."""
    current, intended = load("wan1", "wan1.cfg")
    result = compare(current.replace("ip route 10.0.50.0/24 172.16.0.6\n", ""), intended, "linux", "wan1", "eth0")
    assert result.L_minus == ["ip route 10.0.50.0/24 172.16.0.6"] and result.L_plus == []


@pytest.mark.parametrize("line, masked", [
    ("username netops privilege 15 secret 9 $9$hash", "username netops privilege 15 secret 9 <masked>"),
    ("enable password plain", "enable password <masked>"),
    ("line vty 0 4 > password 7 0822455D0A16", "line vty 0 4 > password 7 <masked>"),
    ('/user add group=full name=netops password="a b"', "/user add group=full name=netops password=<masked>"),
    ("/interface wifi security add passphrase=x wpa2-pre-shared-key=y",
     "/interface wifi security add passphrase=<masked> wpa2-pre-shared-key=<masked>"),
])
def test_secrets_are_masked(line, masked):
    """Secrets never reach a diff or a log."""
    assert mask_secrets(line) == masked


def test_nested_sections():
    """ФВ-12: nested lines keep their full section path; separators and exits are dropped."""
    text = "router bgp 65000\n address-family ipv4 unicast\n  network 10.0.0.0/16\n exit-address-family\nexit\n!\n"
    assert normalize(text, "linux") == [
        "router bgp 65000",
        "router bgp 65000 > address-family ipv4 unicast",
        "router bgp 65000 > address-family ipv4 unicast > network 10.0.0.0/16",
    ]


def test_ios_order_is_kept_and_others_sorted():
    """ФВ-12: IOS keeps line order; RouterOS and Linux lines are sorted."""
    assert normalize("ip route 2.0.0.0 255.0.0.0 1.1.1.1\nip route 1.0.0.0 255.0.0.0 1.1.1.1\n", "ios")[0].startswith(
        "ip route 2.")
    assert normalize("/ip route add gateway=1.1.1.1 dst-address=2.0.0.0/8\n/ip dns set servers=1.1.1.1\n",
                     "routeros") == ["/ip dns set servers=1.1.1.1", "/ip route add dst-address=2.0.0.0/8 gateway=1.1.1.1"]


@pytest.mark.parametrize("line, name", [
    ("interface Ethernet0/1 > description core2", "interface Ethernet0/1"),
    ("ip route 10.0.0.0 255.0.0.0 10.0.0.1", "ip route 10.0.0.0 255.0.0.0 10.0.0.1"),
    ("/interface ethernet set [ find default-name=ether2 ] comment=sw1", "/interface ethernet"),
    ("/interface bridge port add bridge=bridge1 interface=ether2", "/interface bridge port"),
])
def test_section(line, name):
    """ФВ-13: every difference is attributed to a configuration section."""
    assert section(line) == name


@pytest.mark.parametrize("sample, platform, mgmt, vrf", [
    ("core1.cfg", "ios", "Ethernet0/0", "clab-mgmt"),
    ("dist1.rsc", "routeros", "ether1", "mgmt"),
    ("wan1.cfg", "linux", "eth0", None),
])
def test_management_vrf_is_read_from_configuration(sample, platform, mgmt, vrf):
    """ФВ-12: the management VRF is found through the management interface, not by a fixed name."""
    lines = normalize((RUNNING / sample).read_text(), platform)
    assert management_vrf(lines, platform, mgmt) == vrf


def test_management_vrf_lines_are_dropped_only_for_that_vrf():
    """ФВ-12: lines of the management VRF are ignored; the same lines in another VRF are drift."""
    ios = ("vrf definition clab-mgmt\n address-family ipv4\n exit-address-family\n"
           "vrf definition blue\n address-family ipv4\n exit-address-family\n"
           "interface Ethernet0/0\n vrf forwarding clab-mgmt\n"
           "ip route vrf clab-mgmt 0.0.0.0 0.0.0.0 10.255.0.1\nip route vrf blue 0.0.0.0 0.0.0.0 10.0.0.1\n")
    assert normalize(ios, "ios", "Ethernet0/0") == [
        "vrf definition blue",
        "vrf definition blue > address-family ipv4",
        "vrf definition blue > exit-address-family",
        "ip route vrf blue 0.0.0.0 0.0.0.0 10.0.0.1",
    ]
    ros = ("/ip vrf add interfaces=ether1 name=mgmt\n/ip vrf add interfaces=ether5 name=blue\n"
           "/ip route add gateway=10.255.0.1 routing-table=mgmt\n/ip route add gateway=10.0.0.1 routing-table=blue\n"
           "/ip service set ssh vrf=mgmt\n")
    assert normalize(ros, "routeros", "ether1") == [
        "/ip route add gateway=10.0.0.1 routing-table=blue",
        "/ip vrf add interfaces=ether5 name=blue",
    ]
