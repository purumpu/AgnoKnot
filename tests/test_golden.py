"""Rendered configurations of the lab topology match the reviewed reference files in tests/golden/."""

from pathlib import Path

import pytest

from agnoknot.model import load_model
from agnoknot.render import render_all

ROOT = Path(__file__).parent.parent
GOLDEN = Path(__file__).parent / "golden"


@pytest.fixture(scope="module")
def configs() -> dict[str, str]:
    return render_all(load_model(ROOT / "inventory"))


def test_every_device_has_reference(configs):
    """ФВ-7: there is one reference configuration per lab device."""
    assert sorted(p.stem for p in GOLDEN.glob("*.cfg")) == sorted(configs)


@pytest.mark.parametrize("name", sorted(p.stem for p in GOLDEN.glob("*.cfg")))
def test_matches_reference(configs, name):
    """ФВ-7: IOS L3/L2, RouterOS 7 and FRR configurations are generated exactly as reviewed."""
    assert configs[name] == (GOLDEN / f"{name}.cfg").read_text()
