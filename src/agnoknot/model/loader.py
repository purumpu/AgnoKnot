"""Loading the model from YAML and validating it against the JSON Schema."""

from __future__ import annotations

import json
import subprocess
from functools import cache
from importlib import resources
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from agnoknot.model.types import (
    DEFAULT_SPEED,
    DEFAULT_STP_PRIORITY,
    Device,
    Endpoint,
    Interface,
    Link,
    Management,
    Model,
    StaticRoute,
    Stp,
    Vlan,
)
from agnoknot.model.validate import Issue, ModelError, address_conflicts, check_identifiers

LIST_KEYS = ("devices", "links", "vlans", "static_routes")
YAML = (".yaml", ".yml")


@cache
def schema() -> dict[str, Any]:
    return json.loads(resources.files("agnoknot.model").joinpath("schema.json").read_text())


def read_yaml(path: str | Path) -> dict[str, Any]:
    """Read a model file, or merge all *.yaml/*.yml files of a directory."""
    path = Path(path)
    files = sorted(p for p in path.iterdir() if p.suffix in YAML) if path.is_dir() else [path]
    return _merge_documents([(f.name, f.read_text(encoding="utf-8")) for f in files])


def read_yaml_at(path: str | Path, ref: str) -> dict[str, Any]:
    """Read the model files at `path` as they are in Git commit `ref`."""
    path = Path(path).resolve()
    workdir = path if path.is_dir() else path.parent
    top = Path(_git(workdir, "rev-parse", "--show-toplevel").strip())
    rel = path.relative_to(top).as_posix()
    rel = "" if rel == "." else rel
    if path.is_dir():
        names = sorted(n for n in _git(top, "ls-tree", "--name-only", f"{ref}:{rel}").splitlines()
                       if Path(n).suffix in YAML)
        prefix = f"{rel}/" if rel else ""
        return _merge_documents([(n, _git(top, "show", f"{ref}:{prefix}{n}")) for n in names])
    return _merge_documents([(path.name, _git(top, "show", f"{ref}:{rel}"))])


def head_commit(path: str | Path) -> str | None:
    """Git commit the model files at `path` are checked out from, or None outside a repository."""
    path = Path(path).resolve()
    try:
        return _git(path if path.is_dir() else path.parent, "rev-parse", "HEAD").strip()
    except (ModelError, OSError):
        return None


def uncommitted(path: str | Path) -> bool:
    """The model files at `path` differ from the last commit, or are not in Git at all."""
    path = Path(path).resolve()
    workdir = path if path.is_dir() else path.parent
    try:
        # The repository may be mounted read only: no index refresh.
        return bool(_git(workdir, "--no-optional-locks", "status", "--porcelain", "--", str(path)).strip())
    except (ModelError, OSError):
        return True


def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise ModelError([Issue("git", result.stderr.strip() or f"git {args[0]} failed")])
    return result.stdout


def _merge_documents(docs: list[tuple[str, str]]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for name, text in docs:
        doc = yaml.safe_load(text) or {}
        if not isinstance(doc, dict):
            raise ModelError([Issue("schema", "top level must be a mapping", name)])
        for key, value in doc.items():
            if key in LIST_KEYS and isinstance(value, list):
                merged.setdefault(key, []).extend(value)
            elif key in merged:
                raise ModelError([Issue("duplicate", f"section {key!r} is defined more than once", name)])
            else:
                merged[key] = value
    return merged


@cache
def validator() -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(schema(), format_checker=jsonschema.FormatChecker())


def schema_issues(data: dict[str, Any]) -> list[Issue]:
    return [
        Issue("schema", err.message, "/".join(str(p) for p in err.absolute_path))
        for err in sorted(validator().iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))
    ]


def parse_model(data: dict[str, Any], check_addresses: bool = True) -> Model:
    """Validate a raw model and build its typed form; raise ModelError listing every issue."""
    issues = schema_issues(data)
    if issues:
        raise ModelError(issues)
    issues = check_identifiers(data)
    if issues:
        raise ModelError(issues)
    model = _build(data)
    if check_addresses:
        issues = address_conflicts(model)
        if issues:
            raise ModelError(issues)
    return model


def load_model(path: str | Path, check_addresses: bool = True) -> Model:
    return parse_model(read_yaml(path), check_addresses)


def _management(d: dict[str, Any], parse) -> Management | None:
    m = d.get("management")
    if m is None:
        return None
    return Management(
        interface=m["interface"],
        ipv4=parse(IPv4Interface, m["ipv4"], f"{d['name']}:management"),
        netmiko=m["netmiko"],
        napalm=m.get("napalm"),
        vrf=m.get("vrf"),
    )


def _build(data: dict[str, Any]) -> Model:
    issues: list[Issue] = []

    def parse(kind, text, where):
        try:
            return kind(text)
        except ValueError as exc:
            issues.append(Issue("schema", str(exc), where))
            return None

    devices: dict[str, Device] = {}
    for d in data["devices"]:
        interfaces = {}
        for i in d.get("interfaces", []):
            where = f"{d['name']}:{i['name']}"
            interfaces[i["name"]] = Interface(
                name=i["name"],
                mode=i["mode"],
                enabled=i.get("enabled", True),
                vlan=i.get("vlan"),
                vlans=frozenset(i.get("vlans", [])),
                ipv4=parse(IPv4Interface, i["ipv4"], where) if "ipv4" in i else None,
                description=i.get("description"),
            )
        stp = d.get("stp", {})
        devices[d["name"]] = Device(
            name=d["name"],
            platform=d["platform"],
            role=d["role"],
            management=_management(d, parse),
            stp=Stp(
                mode=stp.get("mode", "none"),
                priority=stp.get("priority", DEFAULT_STP_PRIORITY),
                bridge_mac=stp["bridge_mac"].lower() if "bridge_mac" in stp else None,
                root=frozenset(stp.get("root", [])),
            ),
            interfaces=interfaces,
            ports=tuple(data.get("profiles", {}).get(d.get("profile"), {}).get("ports", [])),
            probes=tuple(IPv4Address(p) for p in d.get("probes", [])),
        )

    links = [
        Link(
            a=Endpoint.parse(l["a"]),
            b=Endpoint.parse(l["b"]),
            lag=l.get("lag"),
            speed=l.get("speed", DEFAULT_SPEED),
            stp_cost=l.get("stp_cost"),
        )
        for l in data.get("links", [])
    ]
    vlans = {v["id"]: Vlan(v["id"], v["name"], v.get("stp", True)) for v in data.get("vlans", [])}

    routes = []
    for idx, r in enumerate(data.get("static_routes", [])):
        prefix = parse(IPv4Network, r["prefix"], f"static_routes[{idx}]")
        if prefix is not None:
            routes.append(StaticRoute(r["device"], prefix, IPv4Address(r["next_hop"])))

    if issues:
        raise ModelError(issues)
    return Model(
        name=data["network"]["name"],
        control_node=data["network"]["control_node"],
        devices=devices,
        links=links,
        vlans=vlans,
        static_routes=routes,
        services=data.get("services", {}),
        raw=data,
    )
