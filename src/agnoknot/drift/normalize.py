"""Normalization of device configurations before comparison (report, 5.3; ФВ-12)."""

from __future__ import annotations

import re

SEPARATOR = " > "
MASK = "<masked>"

# Lines the device writes or changes by itself: headers, timestamps, counters, separators.
VOLATILE = {
    "ios": [
        r"Building configuration",
        r"Current configuration\s*:",
        r"! (Last configuration change|NVRAM config last updated|No configuration change)",
        r"ntp clock-period ",
        r"!",
        r"end$",
    ],
    "routeros": [r"#"],
    "linux": [
        r"Building configuration",
        r"Current configuration",
        r"frr (version|defaults) ",
        r"service integrated-vtysh-config",
        r"!",
        r"end$",
        r"exit(-address-family|-vrf)?$",
    ],
}
# Lines inside a section that the device does not show, while the intended configuration has them.
IMPLICIT = {"ios": [r"no shutdown$"], "routeros": [], "linux": []}
SORTED = {"ios": False, "routeros": True, "linux": True}

SECRET_WORDS = re.compile(r"\b(secret|password|community|key-string)(\s+[0-9])?\s+\S+")
SECRET_ARGS = re.compile(r'\b(password|secret|passphrase|[a-z0-9-]*key)=("(?:[^"\\]|\\.)*"|\S+)')
ROS_TOKEN = re.compile(r'\[ [^\]]* \]|[^\s=]+="(?:[^"\\]|\\.)*"|\S+')
ROS_COMMANDS = ("add", "set")
ROS_SECTION = re.compile(r"(/.*?) (add|set)\b")
ROS_DERIVED = {"/ip address": ("network",)}


def mask_secrets(line: str) -> str:
    """Replace passwords, secrets and keys so they never reach a diff or a log."""
    line = SECRET_WORDS.sub(lambda m: f"{m.group(1)}{m.group(2) or ''} {MASK}", line)
    return SECRET_ARGS.sub(lambda m: f"{m.group(1)}={MASK}", line)


def normalize(text: str, platform: str, management_interface: str | None = None) -> list[str]:
    """Comparable lines of a configuration.

    Volatile lines are dropped and secrets masked; nested lines carry their parent section
    ('interface Ethernet0/1 > ip address ...'); the management interface and the VRF it belongs to
    are dropped; RouterOS and Linux lines are sorted because their order does not matter.
    """
    volatile = [re.compile(p) for p in VOLATILE[platform]]
    implicit = [re.compile(p) for p in IMPLICIT[platform]]
    if platform == "routeros":
        lines = _routeros_lines(text, volatile)
    else:
        lines = _nested_lines(text, volatile, implicit)
    lines = [mask_secrets(l) for l in lines]
    if management_interface:
        vrf = management_vrf(lines, platform, management_interface)
        lines = [l for l in lines if not _is_management(l, platform, management_interface, vrf)]
    return sorted(lines) if SORTED[platform] else lines


def section(line: str) -> str:
    """Configuration section a normalized line belongs to."""
    match = ROS_SECTION.match(line)
    if match:
        return match.group(1)
    return line.split(SEPARATOR, 1)[0]


def _nested_lines(text: str, volatile, implicit) -> list[str]:
    """IOS and FRR: indentation defines sections."""
    result: list[str] = []
    stack: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if any(p.match(line) for p in volatile):
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if stack and any(p.match(line) for p in implicit):
            continue
        result.append(SEPARATOR.join([s for _, s in stack] + [line]))
        stack.append((indent, line))
    return result


def _routeros_lines(text: str, volatile) -> list[str]:
    """RouterOS export (terse or not): one full-path command per line, arguments in a fixed order."""
    joined = re.sub(r"\\\n\s*", "", text)
    result: list[str] = []
    path = ""
    for raw in joined.splitlines():
        line = raw.strip()
        if not line or any(p.match(line) for p in volatile):
            continue
        tokens = ROS_TOKEN.findall(line)
        if line.startswith("/"):
            command = next((i for i, t in enumerate(tokens) if t in ROS_COMMANDS), None)
            if command is None:
                path = line
                continue
            path, tokens = " ".join(tokens[:command]), tokens[command:]
        head = [t for t in tokens if "=" not in t or t.startswith("[")]
        derived = ROS_DERIVED.get(path, ())
        args = sorted(t for t in tokens if "=" in t and not t.startswith("[") and t.split("=", 1)[0] not in derived)
        result.append(" ".join([path] + head + args))
    return result


def management_vrf(lines: list[str], platform: str, interface: str) -> str | None:
    """Name of the VRF the management interface is placed in, read from the configuration itself."""
    for line in lines:
        if platform == "routeros":
            if section(line) == "/ip vrf" and re.search(rf"interfaces=(\S*,)?{re.escape(interface)}(,|\s|$)", line):
                match = re.search(r"\bname=(\S+)", line)
                if match:
                    return match.group(1)
        else:
            match = re.fullmatch(rf"interface {re.escape(interface)}{SEPARATOR}(?:ip )?vrf (?:forwarding|member) (\S+)",
                                 line)
            if match:
                return match.group(1)
    return None


def _is_management(line: str, platform: str, interface: str, vrf: str | None = None) -> bool:
    if platform == "routeros":
        if re.search(rf"(default-name|interface|name)={re.escape(interface)}(\s|$)", line):
            return True
        if vrf is None:
            return False
        name = re.escape(vrf)
        if section(line) in ("/ip vrf", "/routing table") and re.search(rf"\bname={name}(\s|$)", line):
            return True
        return bool(re.search(rf"\b(vrf|routing-table)={name}(\s|$)", line))
    if section(line) == f"interface {interface}":
        return True
    if vrf is None:
        return False
    name = re.escape(vrf)
    return section(line) in (f"vrf definition {vrf}", f"vrf {vrf}") or bool(re.search(rf"\bvrf {name}(\s|$)", line))
