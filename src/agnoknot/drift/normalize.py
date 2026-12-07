"""Normalization of device configurations before comparison (report, 5.3)."""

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
        r"memory free low-watermark processor ",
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
# Defaults of the lab images (IOS XE 26.2 IOL, RouterOS 7.24 CHR) and containerlab service marks.
# Each pattern matches a whole normalized line, so any change of such a line is still drift.
DEFAULTS = {
    "ios": [
        r"version \S+",
        r"service timestamps (debug|log) datetime msec year",
        r"boot-(start|end)-marker",
        r"no aaa new-model",
        r"ip cef",
        r"ipv6 cef",
        r"ipv6 unicast-routing",
        r"login on-success log",
        r"ip audit notify log",
        r"ip audit po max-events 100",
        r"spanning-tree mode rapid-pvst",
        r"vlan internal allocation policy ascending",
        r"ip forward-protocol (nd|udp|udp tftp)",
        r"ip telnet tos C0",
        r"ip telnet comport (enable|flow level 16|receive window 4128|disconnect delay 0)",
        r"ip ftp passive",
        r"no ip http server",
        r"ip tftp (arp-glean|blocksize 512)",
        r"ip ssh bulk-mode 131072",
        r"ip ssh stricthostkeycheck accept-new",
        r"no logging btrace",
        r"control-plane",
        r"line (con|aux) 0",
        r"line (con|aux|vty) 0( 4)? > activation-character 13",
        r"line con 0 > logging synchronous",
        r"interface \S+ > no ip address",
    ],
    "routeros": [
        r"/interface list add comment=clab-mgmt name=clab-management",
        r"/interface list add comment=clab-mgmt exclude=clab-management include=static name=clab-discovery",
        r"/ip neighbor discovery-settings set discover-interface-list=clab-discovery",
        # A disabled object RouterOS 7.24.5 has after boot and removes by itself a few minutes later;
        # whether an export shows it depends only on when it is read.
        r"/system keymat-provider add disabled=yes key-size=0 name=default qkd-cache-size=0 "
        r"qkd-certificate=\*0 type=qkd",
    ],
    "linux": [],
}
# RouterOS arguments that only repeat a default of the CHR image.
ROS_DEFAULT_ARGS = {"disable-running-check=no"}
SORTED = {"ios": False, "routeros": True, "linux": True}
# A platform without rules of its own: nothing is dropped as volatile or default, lines are sorted.

SECRET_WORDS = re.compile(r"\b(secret|password|community|key-string)(\s+[0-9])?\s+\S+")
KEY_HASH = re.compile(r"\b(key-hash\s+\S+)\s+\S+")
SECRET_ARGS = re.compile(r'\b(password|secret|passphrase|[a-z0-9-]*key)=("(?:[^"\\]|\\.)*"|\S+)')
ROS_TOKEN = re.compile(r'\[ [^\]]* \]|[^\s=]+="(?:[^"\\]|\\.)*"|\S+')
ROS_COMMANDS = ("add", "set")
ROS_SECTION = re.compile(r"(/.*?) (add|set)\b")
ROS_DERIVED = {"/ip address": ("network",)}


def mask_secrets(line: str, key_hash: bool = True) -> str:
    """Replace passwords, secrets and keys so they never reach a diff or a log.

    The hash type goes with the value: a secret given in clear text and its stored hash compare equal.
    With key_hash=False the fingerprint of a public key (not a secret) is kept. A RouterOS line (a path
    such as /snmp community) keeps its words: only the values of its secret arguments are masked.
    """
    if not line.startswith("/"):
        line = SECRET_WORDS.sub(lambda m: f"{m.group(1)} {MASK}", line)
    if key_hash:
        line = KEY_HASH.sub(lambda m: f"{m.group(1)} {MASK}", line)
    return SECRET_ARGS.sub(lambda m: f"{m.group(1)}={MASK}", line)


def normalize(text: str, platform: str, management_interface: str | None = None, key_hash: bool = True,
              mask: bool = True, ordered: bool = False) -> list[str]:
    """Comparable lines of a configuration.

    Volatile lines and image defaults are dropped and secrets masked; nested lines carry their parent
    section ('interface Ethernet0/1 > ip address ...'); the management interface, the definition of its
    VRF and the routes in that VRF are dropped, while services reached through the VRF stay compared;
    RouterOS and Linux lines are sorted because their order does not matter.
    With key_hash=False public key fingerprints are compared: the intended text must then carry the
    expected value instead of the placeholder. mask=False keeps secrets (only for building commands,
    never for output); ordered=True keeps the order of the text on every platform.
    A platform absent from the tables gets only the general steps: sections, secrets, management, sorting.
    """
    volatile = [re.compile(p) for p in VOLATILE.get(platform, [])]
    implicit = [re.compile(p) for p in IMPLICIT.get(platform, [])]
    defaults = [re.compile(p) for p in DEFAULTS.get(platform, [])]
    if platform == "routeros":
        lines = _routeros_lines(text, volatile)
    else:
        lines = _nested_lines(text, volatile, implicit)
    if mask:
        lines = [mask_secrets(l, key_hash) for l in lines]
    if management_interface:
        vrf = management_vrf(lines, platform, management_interface)
        lines = [l for l in lines if not _is_management(l, platform, management_interface, vrf)]
    lines = [l for l in lines if not any(p.fullmatch(l) for p in defaults)]
    return sorted(lines) if SORTED.get(platform, True) and not ordered else lines


def routeros_accounts(users: str, keys: str) -> list[str]:
    """Audit lines of RouterOS accounts from '/user print terse' and '/user ssh-keys print terse'.

    /export does not show accounts. Kept: name, group, address and the disabled flag of a user;
    user, key type, size and SHA-256 fingerprint of a key. The login time, timeouts, comments and
    key info change by themselves or do not matter; the base64 padding of the fingerprint is dropped.
    """
    lines = []
    for text, path, keep in ((users, "/user", ("name", "group", "address")),
                             (keys, "/user ssh-keys", ("user", "key-type", "bits", "fingerprint"))):
        for raw in text.splitlines():
            head, *pairs = re.split(r"\s+(?=[\w-]+=)", raw.strip())
            if not pairs:
                continue
            values = dict(p.split("=", 1) for p in pairs)
            args = [f"{k}={values[k].rstrip('=') if k == 'fingerprint' else values[k]}"
                    for k in keep if values.get(k)]
            if "X" in head.split()[1:] or values.get("disabled") == "yes":
                args.append("disabled=yes")
            lines.append(" ".join([path, "add", *sorted(args)]))
    return sorted(lines)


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
        args = sorted(t for t in tokens if "=" in t and not t.startswith("[") and t.split("=", 1)[0] not in derived
                      and t not in ROS_DEFAULT_ARGS)
        if not args and any(t in ROS_DEFAULT_ARGS for t in tokens):
            continue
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
        if section(line) in ("/ip vrf", "/routing table"):
            return bool(re.search(rf"\bname={name}(\s|$)", line))
        return section(line) in ("/ip route", "/ipv6 route") and bool(re.search(rf"\brouting-table={name}(\s|$)", line))
    if section(line) == f"interface {interface}":
        return True
    if vrf is None:
        return False
    name = re.escape(vrf)
    if section(line) in (f"vrf definition {vrf}", f"vrf {vrf}"):
        return True
    return bool(re.match(rf"ip(v6)? route (vrf {name}\s|.*\svrf {name}$)", line))
