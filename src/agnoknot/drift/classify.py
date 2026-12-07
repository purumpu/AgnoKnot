"""Criticality of drift: every line of L+ and L- gets a class by explicit rules of its platform."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agnoknot.drift.compare import Comparison
from agnoknot.drift.normalize import SEPARATOR, section

MINOR, SIGNIFICANT, CRITICAL = "minor", "significant", "critical"
LEVELS = (MINOR, SIGNIFICANT, CRITICAL)

# Access, accounts, management services and logging: a change here opens or hides the device.
CRITICAL_LINES = {
    "ios": [r"username ", r"ip ssh", r"line vty", r"(no )?ip http", r"snmp-server", r"logging ",
            r"enable (secret|password)", r"aaa "],
    "routeros": [r"/user", r"/ip service", r"/ip ssh", r"/snmp", r"/system logging", r"/tool mac-server",
                 r"/tool romon"],
    "linux": [r"line vty", r"log ", r"(enable )?password", r"agentx"],
}
# Descriptive text only.
MINOR_LINES = {
    "ios": [r"banner ", rf".*{SEPARATOR}description "],
    "routeros": [r"/system note"],
    "linux": [r"banner ", rf".*{SEPARATOR}description "],
}
ROS_PORT = re.compile(r"/interface ethernet set \[ find default-name=(\S+) \]")
ROS_COMMENT = re.compile(r' comment=("(?:[^"\\]|\\.)*"|\S+)')
ROS_FIND = re.compile(r"\[ [^\]]* \]")


@dataclass(frozen=True)
class Finding:
    """One line of drift: '+' on the device only (L+), '-' in the reference only (L-)."""

    side: str
    line: str
    section: str
    level: str


def highest(levels) -> str | None:
    """The most critical of the given classes, None if there are none."""
    return max(levels, key=LEVELS.index, default=None)


def port_of(line: str, platform: str) -> str | None:
    if platform == "routeros":
        match = ROS_PORT.match(line)
        return match.group(1) if match else None
    name = section(line)
    return name.removeprefix("interface ") if name.startswith("interface ") else None


def enabled_unused(result: Comparison, platform: str, unused: set[str]) -> set[str]:
    """Ports outside the model that the reference keeps shut down, but that are up on the device."""
    if platform == "routeros":
        def shut(line):
            return port_of(line, platform) in unused and " disabled=yes" in line
        return ({port_of(l, platform) for l in result.L_minus if shut(l)}
                - {port_of(l, platform) for l in result.L_plus if shut(l)})
    return {port_of(l, platform) for l in result.L_minus
            if l.endswith(f"{SEPARATOR}shutdown") and port_of(l, platform) in unused}


def classify(result: Comparison, platform: str, unused: set[str] = frozenset()) -> list[Finding]:
    """Class of every line of L+ and L-; a line no rule names is significant.

    An unused port brought up is critical; on RouterOS a line that sets only comment=, or differs from
    its counterpart only in comment=, is minor. A platform without rules of its own has only the rule of ports.
    """
    opened = enabled_unused(result, platform, unused)
    critical = [re.compile(p) for p in CRITICAL_LINES.get(platform, [])]
    minor = [re.compile(p) for p in MINOR_LINES.get(platform, [])]
    plain = {"+": {ROS_COMMENT.sub("", l) for l in result.L_minus},
             "-": {ROS_COMMENT.sub("", l) for l in result.L_plus}}

    def level(side: str, line: str) -> str:
        if port_of(line, platform) in opened or any(p.match(line) for p in critical):
            return CRITICAL
        if any(p.match(line) for p in minor):
            return MINOR
        if platform == "routeros" and ROS_COMMENT.search(line):
            rest = ROS_COMMENT.sub("", line)
            if rest in plain[side] or "=" not in ROS_FIND.sub("", rest):
                return MINOR
        return SIGNIFICANT

    return [Finding(side, line, section(line), level(side, line))
            for side, lines in (("+", result.L_plus), ("-", result.L_minus)) for line in lines]
