"""Backup, revert timer, confirmation and rollback on each platform."""

from pathlib import Path

import pytest

from agnoknot.deploy import revert
from agnoknot.deploy.device import Plan
from agnoknot.drift import report as r
from agnoknot.model import load_model
from doubles import SpyConnections, make_credentials

MODEL = load_model(Path(__file__).parent.parent / "inventory")
CREDS = make_credentials()


def session(outputs=None):
    spy = SpyConnections(outputs or {})
    return spy, spy(host="h")


def sent(spy):
    return [c for _, c in spy.sent]


@pytest.mark.parametrize("platform, seconds, expected", [
    ("ios", 1, 60), ("ios", 60, 60), ("ios", 61, 120), ("routeros", 45, 45), ("linux", 45, 45)])
def test_timer_of_the_device(platform, seconds, expected):
    assert revert.timer_seconds(platform, seconds) == expected


def test_ios_archive_then_change_under_the_revert_timer():
    spy, conn = session()
    p = Plan("core1", "ios", prepare=["archive", "path unix:agnoknot", "maximum 5", "exit"],
             commands=["interface Ethernet0/1", "no shutdown", "exit"])
    assert revert.prepare(conn, p) == [] and revert.protect(conn, p, 90) == []
    assert revert.apply(conn, p, 90) == []
    assert revert.confirm(conn, p) == []
    assert sent(spy) == ["configure terminal", "archive", "path unix:agnoknot", "maximum 5", "exit",
                         "configure terminal revert timer 2", "interface Ethernet0/1", "no shutdown", "exit",
                         "configure confirm", "write memory"]


def test_ios_rejected_line_is_reported_and_reverted_now():
    spy, conn = session({"ip route 1.1.1.1": "ip route 1.1.1.1\n% Incomplete command."})
    p = Plan("core1", "ios", commands=["ip route 1.1.1.1"])
    assert revert.prepare(conn, p) == []
    assert revert.apply(conn, p, 60) == ["% Incomplete command."]
    revert.revert_now(conn, p)
    assert sent(spy)[-1] == "configure revert now"


def test_ios_accounts_are_removed_with_confirmation():
    spy, conn = session({"no username admin": "This operation will remove all username related configurations "
                                              "with same name.Do you want to continue? [confirm]"})
    p = Plan("core1", "ios", accounts=["no username admin"])
    assert revert.remove_accounts(conn, p) == []
    assert sent(spy) == ["configure terminal", "no username admin", "", "end", "write memory"]
    assert revert.remove_accounts(conn, Plan("sw1", "ios")) == []


def test_routeros_export_inverse_script_and_scheduler(monkeypatch):
    uploads = []
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: uploads.append((name, text)))
    spy, conn = session()
    p = Plan("dist1", "routeros", commands=["/ip dns set servers=10.255.0.10"],
             undo=["/ip dns set servers=10.255.0.9"], accounts=["/user remove [find name=admin]"])
    assert revert.protect(conn, p, 120) == [] and revert.apply(conn, p, 120) == []
    assert uploads == [("agnoknot-undo.rsc", "/ip dns set servers=10.255.0.9\n")]
    assert sent(spy) == [
        "/export terse file=agnoknot-pre",
        '/system scheduler add name=agnoknot-revert interval=120s on-event="/system scheduler remove '
        '[find name=agnoknot-revert]; /import file-name=agnoknot-undo.rsc"',
        "/ip dns set servers=10.255.0.10"]
    revert.confirm(conn, p)
    revert.remove_accounts(conn, p)
    revert.revert_now(conn, p)
    assert sent(spy)[3:] == ["/system scheduler remove [find name=agnoknot-revert]", "/user remove [find name=admin]",
                             "/system scheduler remove [find name=agnoknot-revert]",
                             "/import file-name=agnoknot-undo.rsc"]


def test_routeros_error_is_reported():
    spy, conn = session({"/ip dns set x=1": "expected end of command (line 1 column 13)"})
    assert revert.apply(conn, Plan("dist1", "routeros", commands=["/ip dns set x=1"]), 60) == [
        "expected end of command (line 1 column 13)"]


def test_frr_copy_background_reload_and_confirmation():
    spy, conn = session()
    p = Plan("wan1", "linux", commands=["ip route 10.9.0.0/16 172.16.0.1"])
    assert revert.protect(conn, p, 90) == [] and revert.apply(conn, p, 90) == []
    copy, timer, change = sent(spy)
    assert copy == "vtysh -c 'show running-config' > /home/netops/agnoknot-pre.conf"
    assert "sleep 90; sudo /usr/lib/frr/frr-reload.py --reload /home/netops/agnoknot-pre.conf" in timer
    assert timer.startswith("nohup setsid sh -c ") and timer.endswith("echo $! > /home/netops/agnoknot-timer.pid")
    assert change == "vtysh -c 'configure terminal' -c 'ip route 10.9.0.0/16 172.16.0.1' -c end"
    revert.confirm(conn, p)
    revert.revert_now(conn, p)
    assert sent(spy)[3:] == ["kill $(cat /home/netops/agnoknot-timer.pid)", "vtysh -c 'write memory'",
                             "kill $(cat /home/netops/agnoknot-timer.pid)",
                             "sudo /usr/lib/frr/frr-reload.py --reload /home/netops/agnoknot-pre.conf"]


def test_frr_removes_the_added_lines_before_reloading_the_copy():
    """Both the timer on the device and an immediate rollback run each negation alone, then the reload."""
    spy, conn = session()
    p = Plan("srv1", "linux", commands=["interface eth1", "description dist1 rev B", "exit"],
             undo=["interface eth1 > no description", "no ip route 10.99.0.0/16 10.0.10.1"])
    negations = ["vtysh -c 'configure terminal' -c 'interface eth1' -c 'no description' -c end",
                 "vtysh -c 'configure terminal' -c 'no ip route 10.99.0.0/16 10.0.10.1' -c end"]
    reload = "sudo /usr/lib/frr/frr-reload.py --reload /home/netops/agnoknot-pre.conf"
    revert.protect(conn, p, 90)
    timer = sent(spy)[1]
    assert "sleep 90; " + "; ".join(negations).replace("'", "'\"'\"'") + "; " + reload in timer
    revert.revert_now(conn, p)
    assert sent(spy)[2:] == ["kill $(cat /home/netops/agnoknot-timer.pid)", *negations, reload]


def test_frr_rejected_command():
    spy, conn = session({"vtysh -c 'configure terminal' -c 'ip rout x' -c end": "% Unknown command: ip rout x"})
    assert revert.apply(conn, Plan("wan1", "linux", commands=["ip rout x"]), 60) == ["% Unknown command: ip rout x"]


def test_difference_from_the_copy():
    before = r.reference(MODEL, "core1", CREDS.public_key)
    dev = MODEL.devices["core1"]
    assert revert.difference(dev, before, before) == []
    assert revert.difference(dev, before, before.replace(" description core2", " description other")) == [
        "+ interface Ethernet0/1 > description other", "- interface Ethernet0/1 > description core2"]
    keymat = ("/system keymat-provider add disabled=yes key-size=0 name=default qkd-cache-size=0 "
              "qkd-certificate=*0 type=qkd\n")
    br1 = r.reference(MODEL, "br1", CREDS.public_key)
    assert revert.difference(MODEL.devices["br1"], br1, br1 + keymat) == []


def test_upload_writes_over_sftp(monkeypatch):
    written = {}

    class Sftp:
        @classmethod
        def from_transport(cls, transport):
            written["transport"] = transport
            return cls()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def putfo(self, data, name):
            written[name] = data.read().decode()

    monkeypatch.setattr(revert.paramiko, "SFTPClient", Sftp)

    class Channel:
        def get_transport(self):
            return "transport"

    conn = type("Conn", (), {"remote_conn": Channel()})()
    revert.upload(conn, "agnoknot-undo.rsc", "/ip dns set servers=1.1.1.1\n")
    assert written == {"transport": "transport", "agnoknot-undo.rsc": "/ip dns set servers=1.1.1.1\n"}
