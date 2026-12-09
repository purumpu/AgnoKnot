"""Backup, revert timer, confirmation and rollback on each platform."""

import os
import re
import shutil
import subprocess
import time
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


FRR_TIMER = re.compile(
    r"nohup setsid sh -c 'echo \$\$ > /home/netops/agnoknot-timer\.pid; sleep (\d+); "
    r"grep -qx ([0-9a-f]{16}) /home/netops/agnoknot-armed \|\| exit 0; sh /home/netops/agnoknot-undo\.sh; "
    r"sudo /usr/lib/frr/frr-reload\.py --reload /home/netops/agnoknot-pre\.conf' > /dev/null 2>&1 < /dev/null &")
FRR_DISARM = ["echo disarmed > /home/netops/agnoknot-armed", "kill -- -$(cat /home/netops/agnoknot-timer.pid)"]


def test_frr_copy_background_reload_and_confirmation(monkeypatch):
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: None)
    spy, conn = session()
    p = Plan("wan1", "linux", commands=["ip route 10.9.0.0/16 172.16.0.1"])
    assert revert.protect(conn, p, 90) == [] and revert.apply(conn, p, 90) == []
    copy, arm, timer, change = sent(spy)
    assert copy == ("vtysh -c 'show running-config' | sed -e '/^Building configuration/d' "
                    "-e '/^Current configuration/d' -e '/^$/d' > /home/netops/agnoknot-pre.conf; "
                    "grep -qx end /home/netops/agnoknot-pre.conf || echo '% incomplete copy of the configuration'")
    seconds, token = FRR_TIMER.fullmatch(timer).groups()
    assert seconds == "90" and arm == f"echo {token} > /home/netops/agnoknot-armed"
    assert change == "vtysh -c 'configure terminal' -c 'ip route 10.9.0.0/16 172.16.0.1' -c end"
    revert.confirm(conn, p)
    revert.revert_now(conn, p)
    assert sent(spy)[4:] == [*FRR_DISARM, "vtysh -c 'write memory'", *FRR_DISARM, "sh /home/netops/agnoknot-undo.sh",
                             "sudo /usr/lib/frr/frr-reload.py --reload /home/netops/agnoknot-pre.conf"]


@pytest.mark.parametrize("count", [0, 1, 40])
def test_frr_timer_command_does_not_grow_with_the_change(monkeypatch, count):
    """The negations go to a script beside the copy; the command that starts the timer stays short."""
    uploads = {}
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: uploads.update({name: text}))
    spy, conn = session()
    undo = [f"interface eth{i} > no description" for i in range(count)]
    revert.protect(conn, Plan("vpn1", "linux", undo=undo), 300)
    timer = sent(spy)[2]
    assert FRR_TIMER.fullmatch(timer) and len(timer) == 276
    assert len(timer) < 511  # width of the Netmiko terminal: a longer command wraps and its echo is not found
    script = uploads["/home/netops/agnoknot-undo.sh"].splitlines()
    assert len(script) == count and all(
        line == f"vtysh -c 'configure terminal' -c 'interface eth{i}' -c 'no description' -c end"
        for i, line in enumerate(script))


def test_frr_rollback_runs_the_script_before_reloading_the_copy():
    spy, conn = session()
    revert.revert_now(conn, Plan("srv1", "linux", undo=["no ip route 10.99.0.0/16 10.0.10.1"]))
    assert sent(spy) == [*FRR_DISARM, "sh /home/netops/agnoknot-undo.sh",
                         "sudo /usr/lib/frr/frr-reload.py --reload /home/netops/agnoknot-pre.conf"]


class Shell:
    """Runs each command in bash with job control, as in the interactive SSH session of Netmiko."""

    def send_command(self, command):
        result = subprocess.run(["bash", "-c", "set -m; " + command], capture_output=True, text=True, timeout=10)
        return result.stdout + result.stderr


FRR_SHOWN = """Building configuration...

Current configuration:
!
frr version 10.4.1
frr defaults traditional
hostname srv1
!
interface eth1
 description dist1
exit
!
end
"""


@pytest.fixture
def frr_on_disk(monkeypatch, tmp_path):
    """The FRR files in a temporary folder; vtysh prints FRR_SHOWN, the undo script and frr-reload write a log."""
    log = tmp_path / "log"
    for name, file in [("FRR_PRE", "pre.conf"), ("FRR_PID", "timer.pid"), ("FRR_UNDO", "undo.sh"),
                       ("FRR_ARMED", "armed")]:
        monkeypatch.setattr(revert, name, str(tmp_path / file))
    monkeypatch.setattr(revert, "FRR_COPY", revert.FRR_COPY.replace("/home/netops/agnoknot-pre.conf",
                                                                    str(tmp_path / "pre.conf")))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "shown").write_text(FRR_SHOWN)
    (tmp_path / "bin" / "vtysh").write_text(f"#!/bin/sh\ncat {tmp_path / 'bin' / 'shown'}\n")
    (tmp_path / "bin" / "vtysh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    monkeypatch.setattr(revert, "FRR_RELOAD", f"echo reload >> {log}")
    monkeypatch.setattr(revert, "_frr_undo", lambda p: f"echo undo >> {log}\n")
    monkeypatch.setattr(revert, "upload", lambda conn, name, text: Path(name).write_text(text))
    return log


def steps(log):
    return [line.split()[0] for line in log.read_text().splitlines()] if log.exists() else []


def test_frr_copy_is_a_configuration_frr_reload_takes(frr_on_disk):
    """The copy starts at the configuration itself, without the header of show running-config."""
    assert revert.protect(Shell(), Plan("srv1", "linux"), 60) == []
    revert.revert_now(Shell(), Plan("srv1", "linux"))
    pre = Path(revert.FRR_PRE).read_text()
    assert pre == FRR_SHOWN.split("Current configuration:\n", 1)[1]
    assert pre.startswith("!\nfrr version 10.4.1\n") and pre.endswith("end\n")


def test_frr_incomplete_copy_stops_the_change(frr_on_disk):
    shown = frr_on_disk.parent / "bin" / "shown"
    shown.write_text(FRR_SHOWN.replace("end\n", ""))
    assert revert.protect(Shell(), Plan("srv1", "linux"), 60) == ["% incomplete copy of the configuration"]
    shown.write_text("")
    assert revert.protect(Shell(), Plan("srv1", "linux"), 60) == ["% incomplete copy of the configuration"]
    assert not Path(revert.FRR_ARMED).exists() and not Path(revert.FRR_UNDO).exists()  # no timer was started


@pytest.mark.skipif(not shutil.which("setsid"), reason="needs setsid")
def test_frr_timer_with_a_real_shell(frr_on_disk):
    """Unconfirmed: the job runs the script, then the reload. Confirmed: nothing runs, even after the timer."""
    p = Plan("srv1", "linux")
    revert.protect(Shell(), p, 1)
    time.sleep(2.5)
    assert steps(frr_on_disk) == ["undo", "reload"]
    frr_on_disk.unlink()
    revert.protect(Shell(), p, 1)
    time.sleep(0.3)
    revert.confirm(Shell(), p)
    time.sleep(2)
    assert steps(frr_on_disk) == []
    revert.protect(Shell(), p, 1)
    time.sleep(0.3)
    revert.revert_now(Shell(), p)
    time.sleep(2)
    assert steps(frr_on_disk) == ["undo", "reload"]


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
