"""Typed, vendor-neutral representation of the network model (report, 5.3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any

DEFAULT_SPEED = 1000
DEFAULT_STP_PRIORITY = 32768


def rstp_port_cost(speed_mbps: int) -> int:
    """IEEE 802.1D-2004 path cost for a port of the given speed."""
    return max(1, 20_000_000 // speed_mbps)


@dataclass(frozen=True, order=True)
class Endpoint:
    device: str
    interface: str

    @classmethod
    def parse(cls, text: str) -> Endpoint:
        device, interface = text.split(":", 1)
        return cls(device, interface)

    def __str__(self) -> str:
        return f"{self.device}:{self.interface}"


@dataclass(frozen=True)
class Stp:
    mode: str = "none"
    priority: int = DEFAULT_STP_PRIORITY
    bridge_mac: str | None = None
    root: frozenset[int] = frozenset()

    @property
    def enabled(self) -> bool:
        return self.mode != "none"


@dataclass(frozen=True)
class Interface:
    name: str
    mode: str
    enabled: bool = True
    vlan: int | None = None
    vlans: frozenset[int] = frozenset()
    ipv4: IPv4Interface | None = None
    description: str | None = None

    @property
    def allowed_vlans(self) -> frozenset[int]:
        """A(e) at this end of a link: VLANs carried by the port."""
        if self.mode == "access":
            return frozenset({self.vlan})
        if self.mode == "trunk":
            return self.vlans
        return frozenset()


@dataclass(frozen=True)
class Management:
    """Out-of-band access to a device; the interface itself is not rendered.

    vrf is the VRF of the management interface; management services (NTP, DNS, syslog) are reached through it.
    """

    interface: str
    ipv4: IPv4Interface
    netmiko: str
    napalm: str | None = None
    vrf: str | None = None


@dataclass(frozen=True)
class Device:
    name: str
    platform: str
    role: str
    management: Management | None = None
    stp: Stp = Stp()
    interfaces: dict[str, Interface] = field(default_factory=dict)
    ports: tuple[str, ...] = ()  # every port of the device by its platform profile; empty without a profile
    probes: tuple[IPv4Address, ...] = ()  # addresses the device must reach after a deployment


@dataclass(frozen=True)
class Link:
    a: Endpoint
    b: Endpoint
    lag: str | None = None
    speed: int = DEFAULT_SPEED
    stp_cost: int | None = None

    @property
    def key(self) -> tuple[Endpoint, Endpoint]:
        """Orientation-independent identifier of the link."""
        return tuple(sorted((self.a, self.b)))  # type: ignore[return-value]

    @property
    def cost(self) -> int:
        """Port cost gamma(e)."""
        return self.stp_cost if self.stp_cost is not None else rstp_port_cost(self.speed)

    def __str__(self) -> str:
        a, b = self.key
        return f"{a}--{b}"


@dataclass(frozen=True)
class Vlan:
    id: int
    name: str
    stp: bool = True


@dataclass(frozen=True)
class StaticRoute:
    device: str
    prefix: IPv4Network
    next_hop: IPv4Address


@dataclass
class Model:
    name: str
    control_node: str
    devices: dict[str, Device]
    links: list[Link]
    vlans: dict[int, Vlan]
    static_routes: list[StaticRoute]
    services: dict[str, Any]
    raw: dict[str, Any]

    def interface(self, endpoint: Endpoint) -> Interface:
        return self.devices[endpoint.device].interfaces[endpoint.interface]

    def sigma(self, w: int, v: str) -> bool:
        """sigma_w(v): STP runs on node v for VLAN w."""
        vlan = self.vlans.get(w)
        return self.devices[v].stp.enabled and (vlan is None or vlan.stp)
