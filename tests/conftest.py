import copy
from pathlib import Path

import pytest

from agnoknot.model import read_yaml

DATA = Path(__file__).parent / "data"


@pytest.fixture
def five_nodes_path() -> Path:
    return DATA / "five_nodes.yaml"


@pytest.fixture
def five_nodes_data(five_nodes_path) -> dict:
    return copy.deepcopy(read_yaml(five_nodes_path))

