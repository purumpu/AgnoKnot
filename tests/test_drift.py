"""Normalization and comparison of current and intended configurations."""

from pathlib import Path

import pytest

from agnoknot.drift import compare, management_vrf, mask_secrets, normalize, section
from agnoknot.drift.normalize import MASK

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
    """Headers, timestamps, counters, argument order and the management interface are ignored."""
    current, intended = load(device, sample)
    result = compare(current, intended, platform, device, mgmt)
    assert result.in_sync, result.to_text()
    assert result.delta == 0
    assert result.to_text() == f"{device}: in sync"


@pytest.mark.parametrize("device, sample, platform, mgmt", SAMPLES)
def test_management_interface_is_compared_when_not_excluded(device, sample, platform, mgmt):
    """Only the management interface named by the model is filtered out."""
    current, intended = load(device, sample)
    assert not compare(current, intended, platform, device).in_sync


def test_ios_drift():
    """A manual change shows as L+ and L- with its section and drift degree."""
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
    """'no shutdown' is implicit on IOS, but a shut interface is a difference."""
    current, intended = load("core1", "core1.cfg")
    current = current.replace(" ip address 10.0.0.1 255.255.255.252\n", " ip address 10.0.0.1 255.255.255.252\n shutdown\n")
    assert compare(current, intended, "ios", "core1", "Ethernet0/0").L_plus == ["interface Ethernet0/1 > shutdown"]


def test_netops_key_is_audited_by_presence_only():
    """A removed key of netops is drift; a replaced key is not, since its fingerprint is masked."""
    current, intended = load("core1", "core1.cfg")
    removed = current.replace("  key-hash ssh-rsa 0123456789ABCDEF0123456789ABCDEF\n", "")
    assert compare(removed, intended, "ios", "core1", "Ethernet0/0").L_minus == [
        "ip ssh pubkey-chain > username netops > key-hash ssh-rsa <masked>"]
    replaced = current.replace("0123456789ABCDEF0123456789ABCDEF", "FEDCBA9876543210FEDCBA9876543210")
    assert compare(replaced, intended, "ios", "core1", "Ethernet0/0").in_sync


def test_routeros_drift():
    """RouterOS lines are compared regardless of order and line continuation."""
    current, intended = load("dist1", "dist1.rsc")
    current = current.replace("set servers=10.255.0.10", "set allow-remote-requests=yes servers=10.255.0.10")
    result = compare(current, intended, "routeros", "dist1", "ether1")
    assert result.L_plus == ["/ip dns set allow-remote-requests=yes servers=10.255.0.10 vrf=mgmt"]
    assert result.L_minus == ["/ip dns set servers=10.255.0.10 vrf=mgmt"]


def test_frr_drift():
    """A missing static route on FRR is reported in L-."""
    current, intended = load("wan1", "wan1.cfg")
    result = compare(current.replace("ip route 10.0.50.0/24 172.16.0.6\n", ""), intended, "linux", "wan1", "eth0")
    assert result.L_minus == ["ip route 10.0.50.0/24 172.16.0.6"] and result.L_plus == []


@pytest.mark.parametrize("line, masked", [
    ("username netops privilege 15 secret 9 $9$hash", "username netops privilege 15 secret <masked>"),
    ("username netops privilege 15 secret <from-vault>", "username netops privilege 15 secret <masked>"),
    ("enable password plain", "enable password <masked>"),
    ("line vty 0 4 > password 7 0822455D0A16", "line vty 0 4 > password <masked>"),
    ("ip ssh pubkey-chain > username netops > key-hash ssh-rsa 0123ABCD",
     "ip ssh pubkey-chain > username netops > key-hash ssh-rsa <masked>"),
    ('/user add group=full name=netops password="a b"', "/user add group=full name=netops password=<masked>"),
    ("/interface wifi security add passphrase=x wpa2-pre-shared-key=y",
     "/interface wifi security add passphrase=<masked> wpa2-pre-shared-key=<masked>"),
    ("snmp-server community public RO", "snmp-server community <masked> RO"),
    ("/snmp community add addresses=10.255.0.0/24 name=monitor",
     "/snmp community add addresses=10.255.0.0/24 name=monitor"),
    ("/snmp community set [ find default=yes ] authentication-password=x",
     "/snmp community set [ find default=yes ] authentication-password=<masked>"),
])
def test_secrets_are_masked(line, masked):
    """Secrets never reach a diff or a log."""
    assert mask_secrets(line) == masked


def test_nested_sections():
    """Nested lines keep their full section path; separators and exits are dropped."""
    text = "router bgp 65000\n address-family ipv4 unicast\n  network 10.0.0.0/16\n exit-address-family\nexit\n!\n"
    assert normalize(text, "linux") == [
        "router bgp 65000",
        "router bgp 65000 > address-family ipv4 unicast",
        "router bgp 65000 > address-family ipv4 unicast > network 10.0.0.0/16",
    ]


def test_ios_order_is_kept_and_others_sorted():
    """IOS keeps line order; RouterOS and Linux lines are sorted."""
    assert normalize("ip route 2.0.0.0 255.0.0.0 1.1.1.1\nip route 1.0.0.0 255.0.0.0 1.1.1.1\n", "ios")[0].startswith(
        "ip route 2.")
    assert normalize("/ip route add gateway=1.1.1.1 dst-address=2.0.0.0/8\n/ip dns set servers=1.1.1.1\n",
                     "routeros") == ["/ip dns set servers=1.1.1.1", "/ip route add dst-address=2.0.0.0/8 gateway=1.1.1.1"]


def test_platform_without_own_rules_gets_general_normalization():
    """Sections, secrets, the management interface and sorting; no line is dropped as volatile or default."""
    text = ("set system host-name r1\ninterface eth1\n description core\ninterface eth0\n address 10.255.0.9/24\n"
            "!\nset system login user netops authentication plaintext-password s3cr3t\n")
    assert normalize(text, "newos", "eth0") == [
        "!",
        "interface eth1",
        "interface eth1 > description core",
        "set system host-name r1",
        f"set system login user netops authentication plaintext-password {MASK}",
    ]
    assert compare(text, text.replace("core", "dist"), "newos", "r1", "eth0").delta > 0


@pytest.mark.parametrize("line, name", [
    ("interface Ethernet0/1 > description core2", "interface Ethernet0/1"),
    ("ip route 10.0.0.0 255.0.0.0 10.0.0.1", "ip route 10.0.0.0 255.0.0.0 10.0.0.1"),
    ("/interface ethernet set [ find default-name=ether2 ] comment=sw1", "/interface ethernet"),
    ("/interface bridge port add bridge=bridge1 interface=ether2", "/interface bridge port"),
])
def test_section(line, name):
    """Every difference is attributed to a configuration section."""
    assert section(line) == name


@pytest.mark.parametrize("sample, platform, mgmt, vrf", [
    ("core1.cfg", "ios", "Ethernet0/0", "clab-mgmt"),
    ("dist1.rsc", "routeros", "ether1", "mgmt"),
    ("wan1.cfg", "linux", "eth0", None),
])
def test_management_vrf_is_read_from_configuration(sample, platform, mgmt, vrf):
    """The management VRF is found through the management interface, not by a fixed name."""
    lines = normalize((RUNNING / sample).read_text(), platform)
    assert management_vrf(lines, platform, mgmt) == vrf


def test_management_vrf_lines_are_dropped_only_for_that_vrf():
    """The definition of the management VRF and its routes are ignored; services reached through it,
    and the same lines in another VRF, are drift."""
    ios = ("vrf definition clab-mgmt\n address-family ipv4\n exit-address-family\n"
           "vrf definition blue\n address-family ipv4\n exit-address-family\n"
           "interface Ethernet0/0\n vrf forwarding clab-mgmt\n"
           "ip route vrf clab-mgmt 0.0.0.0 0.0.0.0 10.255.0.1\nip route vrf blue 0.0.0.0 0.0.0.0 10.0.0.1\n"
           "ipv6 route vrf clab-mgmt ::/0 Ethernet0/0 FD00:255::1\n"
           "logging host 10.255.0.10 vrf clab-mgmt\nntp server vrf clab-mgmt 10.255.0.10\n")
    assert normalize(ios, "ios", "Ethernet0/0") == [
        "vrf definition blue",
        "vrf definition blue > address-family ipv4",
        "vrf definition blue > exit-address-family",
        "ip route vrf blue 0.0.0.0 0.0.0.0 10.0.0.1",
        "logging host 10.255.0.10 vrf clab-mgmt",
        "ntp server vrf clab-mgmt 10.255.0.10",
    ]
    ros = ("/ip vrf add interfaces=ether1 name=mgmt\n/ip vrf add interfaces=ether5 name=blue\n"
           "/ip route add gateway=10.255.0.1 routing-table=mgmt\n/ip route add gateway=10.0.0.1 routing-table=blue\n"
           "/ipv6 route add gateway=fd00:255::1@mgmt routing-table=mgmt\n"
           "/ip service set ssh vrf=mgmt\n/system ntp client set enabled=yes servers=10.255.0.10 vrf=mgmt\n")
    assert normalize(ros, "routeros", "ether1") == [
        "/ip route add gateway=10.0.0.1 routing-table=blue",
        "/ip service set ssh vrf=mgmt",
        "/ip vrf add interfaces=ether5 name=blue",
        "/system ntp client set enabled=yes servers=10.255.0.10 vrf=mgmt",
    ]


@pytest.mark.parametrize("platform, line", [
    ("ios", "version 26.2"),
    ("ios", "line con 0 > activation-character 13"),
    ("ios", "interface Ethernet0/3 > no ip address"),
    ("routeros", "/interface list add comment=clab-mgmt name=clab-management"),
    ("routeros", "/ip neighbor discovery-settings set discover-interface-list=clab-discovery"),
    ("routeros", "/system keymat-provider add disabled=yes key-size=0 name=default qkd-cache-size=0 "
                 "qkd-certificate=*0 type=qkd"),
])
def test_image_defaults_are_dropped(platform, line):
    """Defaults of the lab images and containerlab marks are not compared."""
    assert line not in normalize(line.replace(" > ", "\n "), platform)


@pytest.mark.parametrize("platform, line", [
    ("ios", "aaa new-model"),
    ("ios", "ip http server"),
    ("ios", "line con 0 > password 7 0822455D0A16"),
    ("routeros", "/interface list add name=clab-management"),
    ("routeros", "/system keymat-provider add disabled=no key-size=0 name=default qkd-cache-size=0 "
                 "qkd-certificate=*0 type=qkd"),
])
def test_changed_defaults_are_drift(platform, line):
    """A default line changed on the device is no longer a default and is compared."""
    assert mask_secrets(line) in normalize(line.replace(" > ", "\n "), platform)


def test_routeros_default_arguments_are_dropped():
    """disable-running-check=no of the CHR image is ignored, the other arguments of the line are compared."""
    text = ("/interface ethernet set [ find default-name=ether2 ] disable-running-check=no\n"
            "/interface ethernet set [ find default-name=ether3 ] comment=sw2 disable-running-check=no\n")
    assert normalize(text, "routeros") == ["/interface ethernet set [ find default-name=ether3 ] comment=sw2"]
