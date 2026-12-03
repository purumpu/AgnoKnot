import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments" / "bench_verify"))
from topology import change, generate  # noqa: E402

from agnoknot.model import parse_model
from agnoknot.verify import Delta, apply_delta, preflight
from agnoknot.verify.graphs import D, D_delta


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


def test_fixed_series_and_touched_prefix():
    """НФВ-2: with 15 pods |W| = 30 and |D| = 31 for any n; the change touches one prefix."""
    data = generate(300, pod_count=15)
    model = parse_model(data)
    target = parse_model(apply_delta(data, Delta.from_dict(change(data))))
    assert (len(model.devices), len(model.vlans), len(D(model))) == (300, 30, 31)
    assert [str(d) for d in D_delta(model, target)] == ["10.1.0.0/24"]
    assert preflight(model, Delta.from_dict(change(data)), full=True).valid


def test_too_small_network():
    with pytest.raises(ValueError):
        generate(4)
