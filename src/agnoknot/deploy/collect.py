"""Reading the current configurations from the devices as the automation account, in parallel."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from netmiko import ConnectHandler
from nornir.core.task import Result, Task

from agnoknot.deploy.inventory import nornir
from agnoknot.drift.normalize import mask_secrets
from agnoknot.model.types import Device, Model
from agnoknot.secrets import Credentials

RUNNING = {"ios": "show running-config", "routeros": "/export terse", "linux": "vtysh -c 'show running-config'"}
# Accounts that the running configuration does not show.
ACCOUNTS = {"routeros": ["/user print terse", "/user ssh-keys print terse"]}
READ_TIMEOUT = 120
# A RouterOS prompt at the start of a line: [user@identity] > or [user@identity] /path>
ROS_PROMPT = re.compile(r"^\[[^\]\s]+@[^\]\s]+\]\s*(/[^>]*)?>", re.M)


class IncompleteOutput(Exception):
    """The output of a read command carries the prompt of the device or a line cut short."""


def _cut_line(text: str) -> str | None:
    """First line of a terse RouterOS export that is not one whole command (a path with add or set)."""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and (
                not line.startswith("/") or not set(line.split()) & {"add", "set"}):
            return line
    return None


def read(conn, platform: str, command: str) -> str:
    """Output of a read command. RouterOS output with the prompt inside, or a terse export with a line
    that is not a whole command, is read once more in the same session; if it is still so, IncompleteOutput
    is raised instead of reaching the comparison."""
    try:
        return _read_once(conn, platform, command)
    except IncompleteOutput:  # RouterOS sometimes draws its prompt into the first output after the login
        return _read_once(conn, platform, command)


def _read_once(conn, platform: str, command: str) -> str:
    text = conn.send_command(command, read_timeout=READ_TIMEOUT)
    if platform != "routeros":
        return text
    if ROS_PROMPT.search(text):
        raise IncompleteOutput(f"'{command}': the prompt of the device is inside the output")
    cut = _cut_line(text) if command.endswith("export terse") else None
    if cut is not None:
        raise IncompleteOutput(f"'{command}': line cut short: '{mask_secrets(cut, key_hash=False)[:80]}'")
    return text


@dataclass
class Fetched:
    """Output of one command on one device, or the error that prevented it; accounts: outputs of ACCOUNTS."""

    device: str
    host: str
    text: str = ""
    error: str | None = None
    accounts: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None


def connect(dev: Device, creds: Credentials, connect_handler=None):
    """SSH session as the automation account with the key held in memory; no session log.

    use_keys stays off: in Netmiko it means looking for key files, while pkey is the key itself;
    neither key files nor an SSH agent are consulted.
    """
    return (connect_handler or ConnectHandler)(
        device_type=dev.management.netmiko, host=str(dev.management.ipv4.ip), username=creds.username,
        use_keys=False, pkey=creds.pkey(), allow_agent=False, session_log=None, fast_cli=False)


def run_commands(dev: Device, creds: Credentials, commands: list[str], connect_handler=None) -> list[str]:
    """Outputs of the commands, run one after another in one session."""
    with connect(dev, creds, connect_handler) as conn:
        return [read(conn, dev.platform, c) for c in commands]


def _fetch(task: Task, creds: Credentials, command: str | None, accounts: bool, connect_handler) -> Result:
    dev: Device = task.host.data["device"]
    extra = ACCOUNTS.get(dev.platform, []) if accounts else []
    outputs = run_commands(dev, creds, [command or RUNNING[dev.platform], *extra], connect_handler)
    return Result(host=task.host, result=outputs)


def fetch(model: Model, devices: list[str], creds: Credentials, command: str | None = None,
          workers: int = 16, connect_handler=None, accounts: bool = False) -> list[Fetched]:
    """Run `command` (by default the running configuration of the platform) on every device.

    With accounts=True the commands of ACCOUNTS follow in the same session.
    A failure on one device does not stop the others; error texts never contain the credentials.
    An empty running configuration is an error, an empty output of a given command is not.
    """
    results = nornir(model, devices, workers).run(
        task=_fetch, creds=creds, command=command, accounts=accounts, connect_handler=connect_handler)
    fetched = []
    for name in devices:
        host, multi = str(model.devices[name].management.ipv4.ip), results[name]
        if multi.failed:
            exc = multi[0].exception
            error = creds.redact(f"{type(exc).__name__}: {exc}") if exc else "failed"
            fetched.append(Fetched(name, host, error=error))
        elif command is None and not multi[0].result[0].strip():  # a given command may print nothing
            fetched.append(Fetched(name, host, error="empty output"))
        else:
            fetched.append(Fetched(name, host, text=multi[0].result[0], accounts=multi[0].result[1:]))
    return fetched
