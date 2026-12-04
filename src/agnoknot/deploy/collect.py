"""Reading the current configurations from the devices as the automation account, in parallel."""

from __future__ import annotations

from dataclasses import dataclass

from netmiko import ConnectHandler
from nornir.core.task import Result, Task

from agnoknot.deploy.inventory import nornir
from agnoknot.model.types import Device, Model
from agnoknot.secrets import Credentials

RUNNING = {"ios": "show running-config", "routeros": "/export terse", "linux": "vtysh -c 'show running-config'"}
READ_TIMEOUT = 120


@dataclass
class Fetched:
    """Output of one command on one device, or the error that prevented it."""

    device: str
    host: str
    text: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def connect(dev: Device, creds: Credentials, connect_handler=ConnectHandler):
    """SSH session as the automation account with the key held in memory; no session log.

    use_keys stays off: in Netmiko it means looking for key files, while pkey is the key itself;
    neither key files nor an SSH agent are consulted.
    """
    return connect_handler(device_type=dev.management.netmiko, host=str(dev.management.ipv4.ip),
                           username=creds.username, use_keys=False, pkey=creds.pkey(), allow_agent=False,
                           session_log=None, fast_cli=False)


def run_commands(dev: Device, creds: Credentials, commands: list[str], connect_handler=ConnectHandler) -> str:
    with connect(dev, creds, connect_handler) as conn:
        return "\n".join(conn.send_command(c, read_timeout=READ_TIMEOUT) for c in commands)


def _fetch(task: Task, creds: Credentials, command: str | None, connect_handler) -> Result:
    dev: Device = task.host.data["device"]
    text = run_commands(dev, creds, [command or RUNNING[dev.platform]], connect_handler)
    return Result(host=task.host, result=text)


def fetch(model: Model, devices: list[str], creds: Credentials, command: str | None = None,
          workers: int = 16, connect_handler=ConnectHandler) -> list[Fetched]:
    """Run `command` (by default the running configuration of the platform) on every device.

    A failure on one device does not stop the others; error texts never contain the credentials.
    """
    results = nornir(model, devices, workers).run(
        task=_fetch, creds=creds, command=command, connect_handler=connect_handler)
    fetched = []
    for name in devices:
        host, multi = str(model.devices[name].management.ipv4.ip), results[name]
        if multi.failed:
            exc = multi[0].exception
            error = creds.redact(f"{type(exc).__name__}: {exc}") if exc else "failed"
            fetched.append(Fetched(name, host, error=error))
        elif not multi[0].result.strip():
            fetched.append(Fetched(name, host, error="empty output"))
        else:
            fetched.append(Fetched(name, host, text=multi[0].result))
    return fetched
