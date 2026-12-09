"""One device in a deployment: the commands that bring it to the reference, and the post-check."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Network

from agnoknot.drift.compare import compare_lines
from agnoknot.drift.normalize import (MASK, ROS_SECTION, ROS_TOKEN, SEPARATOR, mask_secrets, normalize,
                                      routeros_accounts)
from agnoknot.drift.report import expected_accounts, reference
from agnoknot.model import Device, Model
from agnoknot.render.context import SECRET
from agnoknot.secrets import Credentials

VIRTUAL = re.compile(r"interface (Vlan|Loopback|Port-channel|Tunnel)\S*$")


@dataclass
class Plan:
    """Commands for one device; they may carry secrets, so only shown() is ever printed or logged.

    prepare: IOS archive lines, applied before the revert timer that needs them;
    commands: the change itself, applied under the revert timer;
    accounts: removal of accounts outside the model, applied only after the change is confirmed;
    undo: RouterOS inverse script that brings the running configuration back; FRR: negations of the lines
    the change adds ('section > command'), run before the copy is reloaded, which restores what it removed;
    current: RouterOS 'set' lines of the reference the undo resets to the values read before the change
    (export omits defaults, export verbose shows them; see complete_undo);
    warnings: differences no command can undo.
    """

    device: str
    platform: str
    prepare: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)
    undo: list[str] = field(default_factory=list)
    current: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.prepare or self.commands or self.accounts)

    def shown(self) -> list[str]:
        return [mask_secrets(c, key_hash=False) for c in self.prepare + self.commands + self.accounts]


def plan(model: Model, name: str, running: str, accounts: list[str], creds: Credentials) -> Plan:
    """Commands that turn the running configuration into the reference: L- lines plus negations of L+ lines.

    The difference is taken on masked lines; added lines get their real secrets from a reference
    rendered with the values from Vault.
    """
    dev = model.devices[name]
    mgmt = dev.management.interface if dev.management else None
    real = normalize(reference(model, name, creds.public_key).replace(SECRET, creds.password), dev.platform,
                     mgmt, key_hash=False, mask=False, ordered=True)
    intended = [mask_secrets(l, key_hash=False) for l in real]
    actual = normalize(running, dev.platform, mgmt, key_hash=False, ordered=True)
    if dev.platform == "routeros":
        extra = expected_accounts(model, creds.public_key)
        intended, real = intended + extra, real + extra
        actual += routeros_accounts(*accounts)
    real_of = dict(zip(intended, real))
    result = compare_lines(actual, intended, name)
    L_plus = sorted(result.L_plus, key=actual.index)
    L_minus = [real_of[l] for l in sorted(result.L_minus, key=intended.index)]
    users = set(model.services.get("users", []))
    p = Plan(name, dev.platform)
    if dev.platform == "routeros":
        _routeros(p, L_plus, L_minus, users)
        # The inverse script swaps the roles of L+ and L-; accounts are not touched by the change itself.
        undo = Plan(name, dev.platform)
        _routeros(undo, [l for l in L_minus if not l.startswith("/user")],
                  [l for l in L_plus if not l.startswith("/user")], users, p.current)
        p.undo = undo.commands
        p.warnings += [f"rollback: {mask_secrets(w, key_hash=False)}" for w in undo.warnings]
    else:
        # A section header repeated on the device is in L+ too, but the section must stay.
        L_plus = [l for l in L_plus if l not in intended]
        children = {l.rsplit(SEPARATOR, 1)[0] for l in actual + intended if SEPARATOR in l}
        _nested(p, L_plus, L_minus, users, children)
        if dev.platform == "linux":
            p.undo = _frr_undo(L_minus, children)
    return p


def _frr_undo(added: list[str], children: set[str]) -> list[str]:
    """FRR: 'section > negation' of every line the change adds; interfaces themselves stay."""
    undo = []
    for line in added:
        path = line.split(SEPARATOR)
        negation = None if line in children else _negation(path[-1], "linux")
        if negation:
            undo.append(SEPARATOR.join([*path[:-1], negation]))
    return undo


# FRR: sections 'no' cannot remove; they leave the running configuration once their lines are gone.
FRR_KEPT = re.compile(r"interface \S+|line vty")
# Default timeout of vtysh sessions in FRR 10.4 (600 s): with it, 'line vty' is not shown.
FRR_VTY_TIMEOUT = "10 0"
# FRR: lines that 'no <line>' does not remove without a trace, and what does.
FRR_UNDO = [
    (re.compile(r"description "), "no description"),  # 'no description <text>' is refused
    (re.compile(r"exec-timeout "), f"exec-timeout {FRR_VTY_TIMEOUT}"),  # 'no exec-timeout' shows 'exec-timeout 0 0'
]


def _negation(last: str, platform: str) -> str | None:
    """Command that removes a line; on FRR some lines are reset to the default instead (FRR_UNDO)."""
    if platform == "linux":
        for pattern, undo in FRR_UNDO:
            if pattern.match(last):
                return undo
    if last.startswith("no "):
        return last[3:]
    if last.startswith("banner "):
        return "no " + " ".join(last.split()[:2])
    if MASK in last:
        before, after = last.split(MASK, 1)
        return None if after.strip() else "no " + before.strip()
    return "no " + last


def _banner(line: str) -> str:
    """IOS shows the banner delimiter as ^C; typed literally, '^' would become the delimiter."""
    match = re.fullmatch(r"(banner \S+) \^C(.*)\^C", line, re.S)
    if not match:
        return line
    delimiter = next(c for c in "#%~|@" if c not in match.group(2))
    return f"{match.group(1)} {delimiter}{match.group(2)}{delimiter}"


def _nested(p: Plan, L_plus: list[str], L_minus: list[str], users: set[str], children: set[str]) -> None:
    """IOS and FRR: global lines first, then each section; within it the negations, then the additions."""
    groups: dict[tuple[str, ...], list[str]] = {(): []}
    removed: list[str] = []
    for line in L_plus:
        path = line.split(SEPARATOR)
        if any(line.startswith(r + SEPARATOR) for r in removed):
            continue
        user = re.match(r"(?:ip ssh pubkey-chain > )?username (\S+)", line)
        if user and user.group(1) not in users:
            if line.startswith("username "):
                p.accounts.append(f"no username {user.group(1)}")
            elif len(path) == 2:
                p.accounts[:0] = ["ip ssh pubkey-chain", f"no username {user.group(1)}", "exit"]
            continue
        if user and line.startswith("username "):
            continue  # replaced by the line of the reference
        last = path[-1]
        if p.platform == "linux" and line in children and FRR_KEPT.fullmatch(line):
            continue  # FRR has no 'no' for these sections: only their lines are removed
        if line in children and len(path) == 1 and last.startswith("interface "):
            removed.append(line)
            groups.setdefault((), []).append(("no " if VIRTUAL.match(last) else "default ") + last)
            continue
        negation = _negation(last, p.platform)
        if negation is None:
            p.warnings.append(f"cannot undo '{line}': its secret is unknown")
            continue
        if line in children:
            removed.append(line)
        groups.setdefault(tuple(path[:-1]), []).append(negation)
    for line in L_minus:
        path = line.split(SEPARATOR)
        if line in children:
            groups.setdefault(tuple(path), [])
        else:
            groups.setdefault(tuple(path[:-1]), []).append(_banner(path[-1]))
    for parent, ops in groups.items():
        target = p.prepare if p.platform == "ios" and parent[:1] == ("archive",) else p.commands
        target += [*parent, *dict.fromkeys(ops), *["exit"] * len(parent)]


def _ros_key(line: str) -> str:
    """Object a RouterOS line refers to: path, command, name and selector, without the arguments."""
    return " ".join(t for t in ROS_TOKEN.findall(line) if "=" not in t or t.startswith("["))


def _ros_args(line: str) -> dict[str, str]:
    return dict(t.split("=", 1) for t in ROS_TOKEN.findall(line) if "=" in t and not t.startswith("["))


BOOLEAN = {"yes": "true", "no": "false"}


def _ros_remove(path: str, args: dict[str, str]) -> str:
    """Remove the objects of path that have every value of args.

    'find topics=info' does not match a list property, so each value is compared as text: a list
    reads as 'a;b' where export shows 'a,b', a reference as the name of its object, a flag as true/false.
    """
    tests = []
    for key, value in args.items():
        text = value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value
        forms = dict.fromkeys([text, text.replace(",", ";"), BOOLEAN.get(text, text)])
        tests.append("(" + " || ".join(f'[:tostr [{path} get $i {key}]]="{f}"' for f in forms) + ")")
    return f":foreach i in=[{path} find] do={{:if ({' && '.join(tests)}) do={{{path} remove $i}}}}"


def _routeros(p: Plan, L_plus: list[str], L_minus: list[str], users: set[str], current: list[str] | None = None) -> None:
    """RouterOS: removals in reverse order of the export, then the reference lines in their order.

    A 'set' line whose values cannot be taken from L- warns, or with `current` given is collected there
    to be undone with the values the device has now.
    """
    replaced = {_ros_key(l): l for l in L_minus if " set " in l}
    for line in reversed(L_plus):
        match = re.match(r"(/.*?) (add|set)\b", line)
        if match is None:
            p.warnings.append(f"cannot undo '{line}'")
            continue
        path, command = match.groups()
        if path == "/user":
            name = _ros_args(line).get("name")
            if name not in users:
                p.accounts.append(f"/user remove [find name={name}]")
                continue
        if path in ("/user", "/user ssh-keys"):
            if path == "/user ssh-keys" and _ros_args(line).get("user") not in users:
                continue  # removed with its user
            p.warnings.append(f"account line '{line}' is managed by provisioning, not by deployment")
            continue
        if command == "add":
            p.commands.append(_ros_remove(path, _ros_args(line)))
            continue
        counterpart = replaced.get(_ros_key(line))
        left = sorted(_ros_args(line).keys() - _ros_args(counterpart).keys()) if counterpart else []
        if (counterpart is None or left) and current is not None:
            current.append(line)
        elif counterpart is None:
            p.warnings.append(f"cannot undo '{line}': the reference sets nothing for it")
        elif left:
            p.warnings.append(f"'{line}': {', '.join(left)} keep their values")
    for line in L_minus:
        if line.startswith("/user"):
            p.warnings.append(f"account line '{line}' is managed by provisioning, not by deployment")
        else:
            p.commands.append(line)


def verbose_commands(p: Plan) -> list[str]:
    """RouterOS commands that show every value, defaults included, of the objects in p.current."""
    return list(dict.fromkeys(f"{ROS_SECTION.match(l).group(1)} export verbose terse" for l in p.current))


EMPTY = '""'


def complete_undo(p: Plan, outputs: list[str]) -> None:
    """Add to the inverse script a 'set' with the present values of every argument a line of p.current changes.

    An argument export verbose does not show is empty on the device and is reset to "".
    """
    now = {_ros_key(l): l for out in outputs for l in normalize(out, "routeros", mask=False, ordered=True)}
    resets = []
    for line in p.current:
        found = now.get(_ros_key(line))
        if found is None:
            p.warnings.append(f"rollback: cannot undo '{mask_secrets(line, key_hash=False)}': not in export verbose")
            continue
        values = _ros_args(found)
        resets.append(" ".join([_ros_key(line), *(f"{k}={values.get(k, EMPTY)}" for k in _ros_args(line))]))
    p.undo[:0] = resets


# Post-check: commands per platform; the caller runs them over a new session, which itself proves
# that the automation account still logs in with its key.
CHECKS = {
    "ios": ("show ip interface brief", "show ip route static", "ping {} repeat 2 timeout 1"),
    "routeros": ("/interface print terse", "/ip route print terse where static", "/ping {} count=2"),
    "linux": ("vtysh -c 'show interface brief'", "vtysh -c 'show ip route static'", "ping -c 2 -W 1 {}"),
}
PING_OK = re.compile(r"Success rate is [1-9]|received=[1-9]|, [1-9]\d* received")


def postcheck_commands(dev: Device) -> list[str]:
    interfaces, routes, ping = CHECKS[dev.platform]
    return [interfaces, routes, *(ping.format(a) for a in dev.probes)]


def postcheck(model: Model, dev: Device, outputs: list[str], skip=()) -> list[str]:
    """Problems found in the outputs of postcheck_commands(); an empty list means the device passed.

    Interfaces of the model that are enabled must be up, its static routes installed, its probes answer.
    Checks named in skip ('interface X', 'route P via N') are not made.
    """
    interfaces, routes, *pings = outputs
    problems = []
    up = _up_interfaces(dev.platform, interfaces)
    problems += [f"interface {n} is not up" for n, i in dev.interfaces.items()
                 if i.enabled and n not in up and f"interface {n}" not in skip]
    table = routes.splitlines()
    for r in (r for r in model.static_routes if r.device == dev.name):
        if f"route {r.prefix} via {r.next_hop}" in skip:
            continue
        if not any(_route_line(dev.platform, line, r.prefix, str(r.next_hop)) for line in table):
            problems.append(f"route {r.prefix} via {r.next_hop} is not installed")
    problems += [f"probe {a} does not answer" for a, out in zip(dev.probes, pings) if not PING_OK.search(out)]
    return problems


def waiting(model: Model, dev: Device, ready: set[str]) -> dict[str, str]:
    """Checks that cannot pass yet, with the devices they wait for, given the devices already in their target state.

    An interface waits for the device at the far end of its link (an SVI: for any device behind a port
    of its VLAN), a static route for the owner of its next hop. Probes never wait.
    """
    far = {a.interface: b.device for l in model.links for a, b in ((l.a, l.b), (l.b, l.a)) if a.device == dev.name}
    result = {}
    for n, i in dev.interfaces.items():
        if n in far:
            peers = {far[n]}
        elif i.mode == "svi":
            peers = {far[p] for p, j in dev.interfaces.items() if p in far and i.vlan in j.allowed_vlans}
        else:
            peers = set()
        if i.enabled and peers and not peers & ready:
            result[f"interface {n}"] = ", ".join(sorted(peers))
    owners = {str(i.ipv4.ip): d.name for d in model.devices.values() for i in d.interfaces.values() if i.ipv4}
    for r in (r for r in model.static_routes if r.device == dev.name):
        owner = owners.get(str(r.next_hop))
        if owner and owner not in ready:
            result[f"route {r.prefix} via {r.next_hop}"] = owner
    return result


def _up_interfaces(platform: str, text: str) -> set[str]:
    up = set()
    for line in text.splitlines():
        fields = line.split()
        if platform == "ios" and len(fields) >= 6 and fields[-2:] == ["up", "up"]:
            up.add(fields[0])
        elif platform == "linux" and len(fields) >= 2 and fields[1] == "up":
            up.add(fields[0])
        elif platform == "routeros":
            name = re.search(r"\bname=(\S+)", line)
            flags = line.split("name=")[0].split()[1:] if name else []
            if name and any("R" in f for f in flags) and not any("X" in f for f in flags):
                up.add(name.group(1))
    return up


def _route_line(platform: str, line: str, prefix: IPv4Network, next_hop: str) -> bool:
    """The route is in the table: RouterOS marks it active (A), FRR selected (>); IOS lists only installed
    routes and omits the length when the classful network has one subnet mask."""
    if platform == "routeros":
        flags = line.split("dst-address=")[0].split()[1:]
        return (f"dst-address={prefix} " in line + " " and f"gateway={next_hop}" in line
                and any("A" in f for f in flags))
    if not re.search(rf"\s{re.escape(str(prefix.network_address))}(/{prefix.prefixlen})?\s", line + " "):
        return False
    if f"via {next_hop}" not in line:
        return False
    return platform == "ios" or ">" in line.split()[0]
