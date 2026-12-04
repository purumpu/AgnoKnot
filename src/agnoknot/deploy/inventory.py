"""Nornir inventory built from the model: one host per device, reached over the management network."""

from __future__ import annotations

import logging

from nornir.core import Nornir
from nornir.core.inventory import Host, Hosts, Inventory
from nornir.plugins.runners import ThreadedRunner

from agnoknot.model.types import Model

# Nornir logs failed tasks with their tracebacks; the results carry the errors instead.
_log = logging.getLogger("nornir")
_log.addHandler(logging.NullHandler())
_log.propagate = False


def nornir(model: Model, devices: list[str], workers: int) -> Nornir:
    """Nornir over the given devices of the model with a pool of `workers` threads."""
    hosts = Hosts()
    for name in devices:
        dev = model.devices[name]
        if dev.management is None:
            raise ValueError(f"{name} has no management address")
        hosts[name] = Host(name=name, hostname=str(dev.management.ipv4.ip), platform=dev.platform,
                           data={"device": dev})
    return Nornir(inventory=Inventory(hosts=hosts), runner=ThreadedRunner(num_workers=max(workers, 1)))
