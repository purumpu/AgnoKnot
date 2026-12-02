"""Generation of device configurations from platform templates (ФВ-7)."""

from __future__ import annotations

import re
from functools import cache
from ipaddress import IPv4Interface, IPv4Network

from jinja2 import Environment, PackageLoader, StrictUndefined

from agnoknot.model import Model
from agnoknot.render.context import RenderError, device_context

TEMPLATE = "{platform}/config.j2"


def netmask(value: IPv4Interface | IPv4Network) -> str:
    """Dotted-decimal mask, as Cisco IOS writes it."""
    return str(value.netmask)


def vlan_list(vlans) -> str:
    """VLAN list with consecutive runs collapsed: [10, 11, 12, 20] -> '10-12,20'."""
    runs: list[list[int]] = []
    for w in sorted(vlans):
        if runs and w == runs[-1][1] + 1:
            runs[-1][1] = w
        else:
            runs.append([w, w])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def hex_number(value: int) -> str:
    """Hexadecimal form used by RouterOS for STP priority: 4096 -> '0x1000'."""
    return f"0x{value:X}"


def ros_value(value) -> str:
    """RouterOS argument value, quoted when it contains spaces or special characters."""
    text = str(value)
    if re.fullmatch(r"[A-Za-z0-9._:/,-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _fail(message: str):
    raise RenderError(message)


@cache
def environment() -> Environment:
    env = Environment(
        loader=PackageLoader("agnoknot.render", "templates"),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters.update(netmask=netmask, vlan_list=vlan_list, hex=hex_number, ros_value=ros_value)
    env.globals["fail"] = _fail
    return env


def render_device(model: Model, name: str) -> str:
    """Intended configuration of one device."""
    context = device_context(model, name)
    return environment().get_template(TEMPLATE.format(platform=context["platform"])).render(context)


def render_all(model: Model) -> dict[str, str]:
    """Intended configurations of all devices, by device name."""
    return {name: render_device(model, name) for name in sorted(model.devices)}
