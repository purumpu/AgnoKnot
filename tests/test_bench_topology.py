import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments" / "bench_verify"))
from topology import change, generate  # noqa: E402

from agnoknot.model import parse_model
from agnoknot.verify import Delta, apply_delta, preflight


@pytest.mark.parametrize("n", [50, 123])
def test_synthetic_topology_is_admitted(n):
    """ФВ-5: the benchmark topology has n nodes, STP rings in every VLAN, and its change passes Valid(Delta)."""
    data = generate(n)
    model = parse_model(data)
    delta = Delta.from_dict(change(data))
    report = preflight(model, delta)
    assert len(model.devices) == n
    assert report.valid, report.to_text()
    assert all(info["mu"] > 0 for info in report.vlans.values())
    assert len(parse_model(apply_delta(data, delta)).devices) == n + 1


def test_too_small_network():
    with pytest.raises(ValueError):
        generate(4)
