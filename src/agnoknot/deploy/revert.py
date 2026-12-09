"""Backup, revert timer, confirmation and rollback on the device itself, for each platform.

The timer runs on the device, so a change is rolled back even when the connection is lost:
IOS — configure terminal revert timer (archive on unix:); RouterOS — /export terse file=agnoknot-pre,
inverse script agnoknot-undo.rsc and a scheduler; FRR — copy of the configuration (show running-config without
its header, as frr-reload takes it; no timer without a whole copy), a script beside it that
removes the lines the change added (one vtysh call each, so a line a partial change never added does not
stop the rest) and a background job that runs the script, then reloads the copy with frr-reload, which
brings back what the change removed or replaced: after the script the device holds only lines of the copy,
so the reload has only to add. The command that starts the job has the same length for any change.
The job acts only while a file beside the copy holds the token of its change: confirmation and an immediate
rollback overwrite the token first, then stop the job by its process group.
"""

from __future__ import annotations

import io
import math
import re
import secrets
import shlex

import paramiko

from agnoknot.deploy.device import Plan
from agnoknot.drift import compare
from agnoknot.drift.normalize import SEPARATOR
from agnoknot.model import Device

PRE = "agnoknot-pre"
UNDO = "agnoknot-undo.rsc"
TIMER = "agnoknot-revert"
FRR_PRE = f"/home/netops/{PRE}.conf"
FRR_PID = "/home/netops/agnoknot-timer.pid"
FRR_UNDO = "/home/netops/agnoknot-undo.sh"
FRR_ARMED = "/home/netops/agnoknot-armed"
FRR_RELOAD = "sudo /usr/lib/frr/frr-reload.py --reload"
# frr-reload refuses the whole file if it has the header of 'show running-config' ('Building configuration...',
# 'Current configuration:'); a copy without the final 'end' is incomplete and stops the change.
FRR_COPY = (f"vtysh -c 'show running-config' | sed -e '/^Building configuration/d' -e '/^Current configuration/d' "
            f"-e '/^$/d' > {FRR_PRE}; grep -qx end {FRR_PRE} || echo '% incomplete copy of the configuration'")
# Seconds to wait after the timer before checking an unreachable device.
MARGIN = 30

ERRORS = {
    "ios": re.compile(r"^% ?(Invalid|Incomplete|Ambiguous|Unknown|.*\berror\b)", re.I | re.M),
    "routeros": re.compile(r"failure:|syntax error|bad command|expected |invalid value|no such item|"
                           r"input does not match", re.I),
    "linux": re.compile(r"^% |\[ERR\]|not permitted|No such file", re.M),
}


def timer_seconds(platform: str, seconds: int) -> int:
    """Time until the device rolls back by itself: IOS counts whole minutes, at least one."""
    return 60 * max(1, math.ceil(seconds / 60)) if platform == "ios" else seconds


def _errors(platform: str, output: str) -> list[str]:
    return [line.strip() for line in output.splitlines() if ERRORS[platform].search(line)]


def _vtysh(commands: list[str]) -> str:
    return "vtysh " + " ".join(f"-c {shlex.quote(c)}" for c in ["configure terminal", *commands, "end"])


def _frr_undo(p: Plan) -> str:
    """Script that removes the lines the change adds, one vtysh call per line."""
    return "".join(_vtysh(line.split(SEPARATOR)) + "\n" for line in p.undo)


def upload(conn, name: str, text: str) -> None:
    """Write a file to the device over SFTP in the SSH connection of the session."""
    with paramiko.SFTPClient.from_transport(conn.remote_conn.get_transport()) as sftp:
        sftp.putfo(io.BytesIO(text.encode()), name)


def prepare(conn, p: Plan) -> list[str]:
    """IOS: configure the archive the revert timer needs; outside the timer, it changes nothing else."""
    if not p.prepare:
        return []
    return _errors("ios", conn.send_config_set(p.prepare))


def protect(conn, p: Plan, seconds: int) -> list[str]:
    """Save the current configuration on the device and start the revert timer (IOS: done by apply)."""
    if p.platform == "routeros":
        out = conn.send_command(f"/export terse file={PRE}", cmd_verify=False)
        upload(conn, UNDO, "\n".join(p.undo) + "\n")
        event = f"/system scheduler remove [find name={TIMER}]; /import file-name={UNDO}"
        out += conn.send_command(f'/system scheduler add name={TIMER} interval={seconds}s on-event="{event}"',
                                 cmd_verify=False)
        return _errors("routeros", out)
    if p.platform == "linux":
        out = conn.send_command(FRR_COPY)
        if _errors("linux", out):  # no timer without a copy: a reload of a broken copy would erase the rest
            return _errors("linux", out)
        upload(conn, FRR_UNDO, _frr_undo(p))  # always written: an older script never runs for this change
        token = secrets.token_hex(8)
        out += conn.send_command(f"echo {token} > {FRR_ARMED}")
        # $! of the shell is not the job: setsid forks when it leads a process group; the job writes its own pid.
        timer = (f"echo $$ > {FRR_PID}; sleep {seconds}; grep -qx {token} {FRR_ARMED} || exit 0; "
                 f"sh {FRR_UNDO}; {FRR_RELOAD} {FRR_PRE}")
        out += conn.send_command(f"nohup setsid sh -c {shlex.quote(timer)} > /dev/null 2>&1 < /dev/null &")
        return _errors("linux", out)
    return []


def apply(conn, p: Plan, seconds: int) -> list[str]:
    """Send the change; error lines of the device are returned, an empty list means it was accepted."""
    if p.platform == "ios":
        minutes = timer_seconds("ios", seconds) // 60
        out = conn.send_config_set(p.commands, config_mode_command=f"configure terminal revert timer {minutes}")
        return _errors("ios", out)
    if p.platform == "routeros":
        return [e for c in p.commands for e in _errors("routeros", conn.send_command(c, cmd_verify=False))]
    return _errors("linux", conn.send_command(_vtysh(p.commands)))


def confirm(conn, p: Plan) -> list[str]:
    """Keep the change: stop the timer and save the configuration."""
    if p.platform == "ios":
        out = conn.send_command_timing("configure confirm")
        conn.save_config()
        return _errors("ios", out)
    if p.platform == "routeros":
        return _errors("routeros", conn.send_command(f"/system scheduler remove [find name={TIMER}]", cmd_verify=False))
    out = _frr_disarm(conn)
    conn.send_command("vtysh -c 'write memory'")
    return _errors("linux", out)


def _frr_disarm(conn) -> str:
    """Overwrite the token, so the job does nothing even if it still runs, then stop the job and its sleep."""
    out = conn.send_command(f"echo disarmed > {FRR_ARMED}")
    conn.send_command(f"kill -- -$(cat {FRR_PID})")  # nothing to stop once the job has ended
    return out


def revert_now(conn, p: Plan) -> list[str]:
    """Roll the change back at once instead of waiting for the timer."""
    if p.platform == "ios":
        return _errors("ios", conn.send_command_timing("configure revert now"))
    if p.platform == "routeros":
        out = conn.send_command(f"/system scheduler remove [find name={TIMER}]", cmd_verify=False)
        out += conn.send_command(f"/import file-name={UNDO}", cmd_verify=False)
        return _errors("routeros", out)
    out = _frr_disarm(conn)
    conn.send_command(f"sh {FRR_UNDO}")  # a line a partial change never added is refused: nothing to remove
    out += conn.send_command(f"{FRR_RELOAD} {FRR_PRE}")
    return _errors("linux", out)


def remove_accounts(conn, p: Plan) -> list[str]:
    """Remove the accounts outside the model; IOS asks to confirm 'no username'."""
    if not p.accounts:
        return []
    if p.platform == "routeros":
        return [e for c in p.accounts for e in _errors("routeros", conn.send_command(c, cmd_verify=False))]
    conn.config_mode()
    out = ""
    for command in p.accounts:
        out += conn.send_command_timing(command)
        if "[confirm]" in out[-200:]:
            out += conn.send_command_timing("")
    conn.exit_config_mode()
    conn.save_config()
    return _errors("ios", out)


def difference(dev: Device, before: str, now: str) -> list[str]:
    """Masked lines by which the running configuration differs from the copy taken before the change:
    '+' only on the device now, '-' only in the copy; empty when the device is restored."""
    mgmt = dev.management.interface if dev.management else None
    result = compare(now, before, dev.platform, dev.name, mgmt, key_hash=False)
    return [f"+ {l}" for l in result.L_plus] + [f"- {l}" for l in result.L_minus]
