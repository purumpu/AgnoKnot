"""Commands of one device (L- lines plus negations of L+ lines) and the post-check."""

from pathlib import Path

import pytest

from agnoknot.deploy.device import (CHECKS, complete_undo, plan, postcheck, postcheck_commands, verbose_commands,
                                    waiting)
from agnoknot.drift import report as r
from agnoknot.drift.normalize import SEPARATOR, normalize
from agnoknot.model import load_model, parse_model, read_yaml
from agnoknot.secrets import public_key_info
from doubles import make_credentials
from helpers import device, model_data, router

ROOT = Path(__file__).parent.parent
MODEL = load_model(ROOT / "inventory")
CREDS = make_credentials()
OTHER = make_credentials()
KEY = public_key_info(CREDS.public_key)


def accounts(*users, key=CREDS.public_key):
    info = public_key_info(key)
    return ["\n".join(f"{i} name={u} group=full address=" for i, u in enumerate(users)),
            f"0 user=netops key-type=rsa bits={info['bits']} info=netops fingerprint=SHA256:{info['sha256']}="]


def running(name):
    """Running configuration that equals the reference: secrets as the device shows them."""
    text = r.reference(MODEL, name, CREDS.public_key)
    return text.replace("secret <from-vault>", "secret 9 $9$stored")


def plan_of(name, text=None, users=("netops",), key=CREDS.public_key):
    return plan(MODEL, name, running(name) if text is None else text, accounts(*users, key=key), CREDS)


@pytest.mark.parametrize("name", sorted(MODEL.devices))
def test_device_in_sync_needs_no_commands(name):
    p = plan_of(name)
    assert p.empty and p.warnings == []


def test_ios_section_gets_negations_then_additions():
    p = plan_of("core1", running("core1").replace(" description core2\n", " description temporary\n"))
    assert p.commands == ["interface Ethernet0/1", "no description temporary", "description core2", "exit"]


def test_ios_extra_sections_are_removed_as_a_whole():
    extra = ("interface Vlan99\n ip address 10.9.9.1 255.255.255.0\nvlan 99\n name test\n"
             "interface Ethernet2/0\n description temp\n no shutdown\n")
    p = plan_of("sw1", running("sw1") + extra)
    assert p.commands == ["no interface Vlan99", "no vlan 99", "default interface Ethernet2/0"]


def test_ios_negations_of_special_lines():
    text = running("core1").replace("banner motd ^CAuthorized access only^C",
                                    "banner motd ^Cwelcome^C\nsnmp-server community public RO")
    text = text.replace(" transport input ssh\n", " transport input ssh\n password 7 0822455D0A16\n")
    p = plan_of("core1", text + "no ip source-route\n")
    assert "ip source-route" in p.commands and "no banner motd" in p.commands
    assert "banner motd #Authorized access only#" in p.commands
    assert p.commands[-3:] == ["line vty 0 4", "no password", "exit"]
    assert p.warnings == ["cannot undo 'snmp-server community <masked> RO': its secret is unknown"]


def test_missing_lines_get_real_secrets_that_are_never_shown():
    text = running("core1").replace("username netops privilege 15 secret 9 $9$stored\n", "")
    text = text.replace("archive\n path unix:agnoknot\n maximum 5\n", "")
    p = plan_of("core1", text)
    assert p.prepare == ["archive", "path unix:agnoknot", "maximum 5", "exit"]
    assert f"username netops privilege 15 secret {CREDS.password}" in p.commands
    assert "username netops privilege 15 secret <masked>" in p.shown()
    assert CREDS.password not in "\n".join(p.shown())


def test_replaced_key_is_swapped_in_the_pubkey_chain():
    p = plan_of("core1", r.reference(MODEL, "core1", OTHER.public_key))
    old = public_key_info(OTHER.public_key)["sha256_hex"]
    assert p.commands == ["ip ssh pubkey-chain", "username netops", f"no key-hash ssh-rsa {old}",
                          f"key-hash ssh-rsa {KEY['sha256_hex']}", "exit", "exit"]


def test_accounts_outside_the_model_are_removed_separately():
    text = running("core1").replace("ip ssh pubkey-chain\n", "ip ssh pubkey-chain\n username admin\n"
                                    "  key-hash ssh-rsa 00FF\n") + "username admin privilege 15 secret 9 $9$x\n"
    p = plan_of("core1", text)
    assert p.commands == [] and not p.empty
    assert p.accounts == ["ip ssh pubkey-chain", "no username admin", "exit", "no username admin"]
    users, keys = accounts("admin", "netops")
    ros = plan(MODEL, "dist1", running("dist1"), [users, keys + "\n1 " + keys[2:].replace("user=netops", "user=admin")],
               CREDS)
    assert ros.commands == [] and ros.accounts == ["/user remove [find name=admin]"] and ros.warnings == []


def test_changed_netops_password_line_is_replaced_not_removed():
    text = running("core1").replace("username netops privilege 15", "username netops privilege 1")
    p = plan_of("core1", text)
    assert p.commands == [f"username netops privilege 15 secret {CREDS.password}"] and p.accounts == []


def test_routeros_removes_extra_objects_and_resets_settings():
    text = running("dist1") + "/ip address add address=10.9.9.1/24 interface=ether5\n"
    text = text.replace("/ip dns set servers=10.255.0.10 vrf=mgmt",
                        "/ip dns set allow-remote-requests=yes servers=10.255.0.9 vrf=mgmt")
    text = text.replace("comment=sw1", 'comment="temp link"') + "/ip cloud set ddns-enabled=yes\n/ip route\nprint\n"
    p = plan_of("dist1", text)
    assert "cannot undo '/ip route print'" in p.warnings
    p.warnings.remove("cannot undo '/ip route print'")
    assert p.commands[:1] == [
        ":foreach i in=[/ip address find] do={:if (([:tostr [/ip address get $i address]]=\"10.9.9.1/24\") && "
        "([:tostr [/ip address get $i interface]]=\"ether5\")) do={/ip address remove $i}}"]
    assert "/ip dns set servers=10.255.0.10 vrf=mgmt" in p.commands
    assert "/interface ethernet set [ find default-name=ether2 ] comment=sw1" in p.commands
    assert sorted(p.warnings) == [
        "'/ip dns set allow-remote-requests=yes servers=10.255.0.9 vrf=mgmt': allow-remote-requests keep their values",
        "cannot undo '/ip cloud set ddns-enabled=yes': the reference sets nothing for it"]


def test_routeros_change_and_undo_leave_the_objects_of_the_image_alone():
    """Lines dropped as defaults of the image are neither removed by the change nor by the inverse script."""
    defaults = ("/system keymat-provider add disabled=yes key-size=0 name=default qkd-cache-size=0 "
                "qkd-certificate=*0 type=qkd\n"
                "/interface list add comment=clab-mgmt exclude=clab-management include=static name=clab-discovery\n")
    text = "".join(l + "\n" for l in running("br1").splitlines() if not l.startswith("/system logging"))
    p = plan_of("br1", text + defaults)
    assert any(c.startswith("/system logging") for c in p.commands)
    assert not [c for c in p.commands + p.undo if "keymat" in c or "clab-" in c]


def test_routeros_removal_compares_lists_references_and_flags_as_text():
    """The inverse script removes the logging rule before its action, so no rule is left with a dangling action."""
    p = plan_of("dist1", running("dist1").replace("/system logging action add", "#").replace("/system logging add", "#"))
    rule, action = p.undo[-2:]
    assert rule == (':foreach i in=[/system logging find] do={:if (([:tostr [/system logging get $i action]]="remote1")'
                    ' && ([:tostr [/system logging get $i topics]]="info")) do={/system logging remove $i}}')
    assert action.startswith(":foreach i in=[/system logging action find]")
    extra = running("dist1") + '/system logging add action=echo topics=info,warning disabled=no prefix="a b"\n'
    removal = plan_of("dist1", extra).commands[0]
    assert '[:tostr [/system logging get $i topics]]="info,warning" || ' \
           '[:tostr [/system logging get $i topics]]="info;warning"' in removal
    assert '="no" || [:tostr [/system logging get $i disabled]]="false"' in removal
    assert '[:tostr [/system logging get $i prefix]]="a b")' in removal


def test_routeros_undo_resets_settings_to_the_values_read_before_the_change():
    text = running("dist1").replace("/ip dns set servers=10.255.0.10 vrf=mgmt\n", "")
    text = text.replace("ether2 ] comment=sw1", "ether2 ]").replace(
        "/system ntp client set enabled=yes vrf=mgmt\n", "")
    p = plan_of("dist1", text)
    assert verbose_commands(p) == ["/system ntp client export verbose terse", "/ip dns export verbose terse",
                                   "/interface ethernet export verbose terse"]
    complete_undo(p, [
        "/ip dns set allow-remote-requests=no cache-size=2048KiB servers=\"\" vrf=main",
        "/interface ethernet set [ find default-name=ether2 ] arp=enabled mtu=1500",
        "/system ntp client set enabled=no mode=unicast vrf=main",
    ])
    assert p.undo[:3] == ["/system ntp client set enabled=no vrf=main", '/ip dns set servers="" vrf=main',
                          '/interface ethernet set [ find default-name=ether2 ] comment=""']
    assert p.warnings == []
    complete_undo(p, [])
    assert len(p.warnings) == 3 and all("not in export verbose" in w for w in p.warnings)


def test_routeros_accounts_are_left_to_provisioning():
    p = plan_of("dist1", key=OTHER.public_key)
    assert p.commands == [] and len(p.warnings) == 2
    assert all("managed by provisioning" in w for w in p.warnings)


def test_frr_keeps_interfaces_and_removes_their_lines():
    p = plan_of("wan1", running("wan1") + "interface eth3\n description temp\nexit\nip route 10.9.0.0/16 172.16.0.1\n"
                                          "interface eth1\n description vpn1\nexit\n")
    assert p.commands == ["no ip route 10.9.0.0/16 172.16.0.1", "interface eth3", "no description", "exit"]


def test_frr_lines_of_the_template_are_removed_in_the_forms_vtysh_takes():
    """description without its text; address, route, shutdown and hostname by 'no' and the whole line."""
    text = running("srv1").replace("hostname srv1", "hostname old").replace(
        "interface eth1\n ip address 10.0.10.10/24\n",
        "interface eth1\n description dist1 rev B\n ip address 10.0.10.10/24\n ip address 10.0.11.10/24\n shutdown\n")
    p = plan_of("srv1", text + "ip route 10.99.0.0/16 10.0.10.1\n")
    assert p.commands == ["no hostname old", "no ip route 10.99.0.0/16 10.0.10.1", "hostname srv1",
                          "interface eth1", "no description", "no ip address 10.0.11.10/24", "no shutdown", "exit"]
    changed = plan_of("vpn1", running("vpn1").replace("description core2", "description core2 rev B"))
    assert changed.commands == ["interface eth1", "no description", "description core2", "exit"]


def frr(lines: list[str], commands: list[str]) -> list[str]:
    """vtysh as far as the test needs: sections, a line added, 'no' removes it ('no description' any text)."""
    lines, section = list(lines), ""
    for c in commands:
        if c == "exit":
            section = ""
        elif c.startswith("interface "):
            section = c + SEPARATOR
        elif c.startswith("no "):
            what = c[3:]
            lines = [l for l in lines if not (l.startswith(section) and (
                l[len(section):] == what or (what == "description" and l[len(section):].startswith("description "))))]
        else:
            lines.append(section + c)
    return lines


def test_frr_rollback_gives_the_exact_copy():
    """A change adds a description, an address, a route and shutdown; its negations and the reload of the copy
    (which only adds what is missing) give back the copy line for line; the reload alone would not."""
    data = read_yaml(ROOT / "inventory")
    srv1 = next(d for d in data["devices"] if d["name"] == "srv1")
    srv1["interfaces"][0].update(description="dist1 rev B", enabled=False)
    data["static_routes"].append({"device": "srv1", "prefix": "10.99.0.0/16", "next_hop": "10.0.10.1"})
    target = parse_model(data)
    copy = running("srv1").replace(" ip address 10.0.10.10/24\n", "")
    p = plan(target, "srv1", copy, accounts(), CREDS)
    assert p.undo == ["no ip route 10.99.0.0/16 10.0.10.1", "interface eth1 > no description",
                      "interface eth1 > no ip address 10.0.10.10/24", "interface eth1 > no shutdown"]

    def lines(text):
        return normalize(text, "linux", "eth0", key_hash=False, ordered=True)

    changed = frr(lines(copy), p.commands)
    assert sorted(changed) == sorted(lines(r.reference(target, "srv1", CREDS.public_key)))
    undone = frr(changed, [c for u in p.undo for c in [*u.split(SEPARATOR), "exit"]])
    assert sorted(undone + [l for l in lines(copy) if l not in undone]) == sorted(lines(copy))
    assert "interface eth1 > description dist1 rev B" in changed + [l for l in lines(copy) if l not in changed]


def frr_lines(text):
    return normalize(text, "linux", "eth0", key_hash=False, ordered=True)


@pytest.mark.parametrize("case", ["removed description, changed address, added route", "changed description"])
def test_frr_negations_leave_only_lines_of_the_copy(case):
    """After the negations the device holds only lines of the copy: the reload of the copy has only to add the
    lines the change removed or replaced, nothing to delete; adding them gives the copy line for line."""
    data = read_yaml(ROOT / "inventory")
    eth1 = next(d for d in data["devices"] if d["name"] == "srv1")["interfaces"][0]
    if case == "changed description":
        eth1["description"] = "dist1 rev B"
        copy = running("srv1").replace("interface eth1\n", "interface eth1\n description dist1 rev A\n")
    else:
        eth1["ipv4"] = "10.0.10.11/24"
        data["static_routes"].append({"device": "srv1", "prefix": "10.99.0.0/16", "next_hop": "10.0.10.1"})
        copy = running("srv1").replace("interface eth1\n", "interface eth1\n description dist1\n")
    target = parse_model(data)
    p = plan(target, "srv1", copy, accounts(), CREDS)
    changed = frr(frr_lines(copy), p.commands)
    assert sorted(changed) == sorted(frr_lines(r.reference(target, "srv1", CREDS.public_key)))
    undone = frr(changed, [c for u in p.undo for c in [*u.split(SEPARATOR), "exit"]])
    assert set(undone) <= set(frr_lines(copy))
    missing = [l for l in frr_lines(copy) if l not in undone]
    assert missing == {"changed description": ["interface eth1 > description dist1 rev A"]}.get(
        case, ["interface eth1 > description dist1", "interface eth1 > ip address 10.0.10.10/24"])
    assert sorted(undone + missing) == sorted(frr_lines(copy))


def test_frr_manual_lines_are_undone_without_a_trace():
    """'line vty' stays and its lines go back to the defaults; passwords are removed without their text;
    everything else by 'no <line>' or by dropping 'no'."""
    text = running("srv1").replace("hostname srv1\n", (
        "hostname other\npassword <secret>\nenable password <secret>\n"
        "log syslog informational\nno ip forwarding\nip router-id 10.9.9.9\nservice password-encryption\n"
    )) + "line vty\n exec-timeout 0 0\n no login\n access-class vtyacl\nexit\n"
    p = plan_of("srv1", text)
    assert p.commands == [
        "no hostname other", "no password", "no enable password",
        "no log syslog informational", "ip forwarding", "no ip router-id 10.9.9.9", "no service password-encryption",
        "hostname srv1", "line vty", "exec-timeout 10 0", "login", "no access-class vtyacl", "exit"]
    assert not p.warnings


def test_ios_removes_a_description_with_its_text():
    p = plan_of("core1", running("core1").replace(" description core2\n", " description core2 rev B\n"))
    assert p.commands == ["interface Ethernet0/1", "no description core2 rev B", "description core2", "exit"]


# Post-check over the outputs of postcheck_commands().

IOS_BRIEF = """Interface              IP-Address      OK? Method Status                Protocol
Ethernet0/1            10.0.0.1        YES NVRAM  up                    up
Ethernet0/2            10.0.10.1       YES NVRAM  administratively down down
Ethernet0/3            unassigned      YES NVRAM  administratively down down"""
IOS_ROUTES = """      10.0.0.0/8 is variably subnetted, 6 subnets, 3 masks
S        10.0.1.0/30 [1/0] via 10.0.0.2
S        10.0.20.0/24 [1/0] via 10.0.0.2"""


def test_ios_postcheck_finds_down_interfaces_and_missing_routes():
    dev = MODEL.devices["core1"]
    assert postcheck_commands(dev) == list(CHECKS["ios"][:2])
    assert postcheck(MODEL, dev, [IOS_BRIEF, IOS_ROUTES]) == [
        "interface Ethernet0/2 is not up", "route 10.0.50.0/24 via 10.0.0.2 is not installed"]


def test_ios_route_without_length_in_a_classful_network():
    data = model_data([router("r1", {"eth1": "10.0.0.1/30"}), router("r2", {"eth1": "10.0.0.2/30"})],
                      [("r1:eth1", "r2:eth1")], vlans=(),
                      routes=[("r1", "10.0.20.0/24", "10.0.0.2")])
    device(data, "r1")["platform"] = "ios"
    model = parse_model(data)
    routes = "      10.0.0.0/24 is subnetted, 1 subnets\nS        10.0.20.0 [1/0] via 10.0.0.2"
    up = "Ethernet0/1 10.0.0.1 YES NVRAM up up\neth1 10.0.0.1 YES NVRAM up up"
    assert postcheck(model, model.devices["r1"], [up, routes]) == []
    other = routes.replace("via 10.0.0.2", "via 10.0.0.6")
    assert postcheck(model, model.devices["r1"], [up, other]) == ["route 10.0.20.0/24 via 10.0.0.2 is not installed"]


def test_routeros_postcheck_reads_flags_and_probes():
    dev = MODEL.devices["br1"]
    commands = postcheck_commands(dev)
    assert commands[-1] == "/ping 10.0.50.10 count=2"
    interfaces = ("0  R name=ether1 default-name=ether1 type=ether\n1  R name=ether2 default-name=ether2 type=ether\n"
                  "2  X name=ether3 default-name=ether3 type=ether")
    routes = "0  As dst-address=0.0.0.0/0 routing-table=main gateway=172.16.0.5 distance=1"
    assert postcheck(MODEL, dev, [interfaces, routes, "sent=2 received=2 packet-loss=0%"]) == [
        "interface ether3 is not up"]
    inactive = routes.replace("As", "s")
    assert postcheck(MODEL, dev, [interfaces.replace("X", "R"), inactive, "sent=2 received=0 packet-loss=100%"]) == [
        "route 0.0.0.0/0 via 172.16.0.5 is not installed", "probe 10.0.50.10 does not answer"]


def test_checks_wait_for_the_far_end_of_a_link_and_the_owner_of_the_next_hop():
    srv1, dist1 = MODEL.devices["srv1"], MODEL.devices["dist1"]
    assert waiting(MODEL, srv1, set()) == {"interface eth1": "dist1", "route 0.0.0.0/0 via 10.0.10.1": "core1"}
    assert waiting(MODEL, srv1, {"dist1", "core1"}) == {}
    assert waiting(MODEL, dist1, {"sw1"}) == {"interface ether3": "sw2", "interface ether4": "srv1"}
    assert waiting(MODEL, dist1, set())["interface vlan20"] == "sw1, sw2"
    assert postcheck(MODEL, srv1, ["", ""], skip={"interface eth1"}) == [
        "route 0.0.0.0/0 via 10.0.10.1 is not installed"]


def test_frr_postcheck_needs_selected_routes():
    dev = MODEL.devices["wan1"]
    brief = "Interface Status VRF Addresses\neth1 up default 172.16.0.2/30\neth2 up default 172.16.0.5/30"
    routes = ("S>* 10.0.0.0/16 [1/0] via 172.16.0.1, eth1, weight 1, 00:00:05\n"
              "S   10.0.50.0/24 [1/0] via 172.16.0.6 inactive")
    assert postcheck(MODEL, dev, [brief, routes]) == ["route 10.0.50.0/24 via 172.16.0.6 is not installed"]
    assert postcheck(MODEL, dev, [brief, routes.replace("S   10.0.50", "S>* 10.0.50")]) == []
