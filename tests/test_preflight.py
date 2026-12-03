import json
from pathlib import Path

import pytest

from agnoknot.model import load_model, parse_model
from agnoknot.verify import AttrChange, Delta, apply_delta, load_delta, preflight
from agnoknot.verify.graphs import D_delta
from helpers import interface


def test_current_model_is_admitted(five_nodes_data):
    """ФВ-6: a correct model passes all conditions and lists its critical links."""
    report = preflight(parse_model(five_nodes_data))
    assert report.valid and report.decision == "admitted"
    assert report.bridges == ["v4:ether3--v5:eth1"]
    assert report.vlans[10] == {"mu": 1, "cyclic_nodes": ["v1", "v2", "v3", "v4"], "roots": ["v1"],
                                "blocked": ["v3:ether2--v4:ether2"]}
    assert report.warnings == []


def test_schema_error_in_target_rejects(five_nodes_data):
    """ФВ-6: a target model that breaks the schema is rejected before graph checks."""
    delta = Delta(Phi=[AttrChange("device", device="v3", set={"stp": {"mode": "spanning"}})])
    report = preflight(parse_model(five_nodes_data), delta)
    assert not report.valid and report.failed() == {"schema"}


def test_inconsistent_delta_rejects(five_nodes_data):
    """ФВ-6: a change that cannot be applied is rejected."""
    report = preflight(parse_model(five_nodes_data), Delta(E_minus=[{"a": "v1:Vlan10", "b": "v5:lo"}]))
    assert report.failed() == {"schema"}


def test_dangling_link_after_interface_removal(five_nodes_data):
    """ФВ-6: removing an interface that still has a link is a schema-level error."""
    delta = Delta(Phi=[AttrChange("interface", device="v5", interface="eth1", remove=True)])
    report = preflight(parse_model(five_nodes_data), delta)
    assert report.failed() == {"schema"}
    assert "endpoint v5:eth1 does not exist" in report.violations[0].message


def test_all_violations_are_listed(five_nodes_data):
    """ФВ-6: the report lists every violated condition at once."""
    delta = Delta(Phi=[
        AttrChange("device", device="v3", set={"stp": {"mode": "none"}}),
        AttrChange("interface", device="v4", interface="ether3", set={"enabled": False}),
        AttrChange("interface", device="v2", interface="Loopback0", set={"mode": "routed", "ipv4": "10.0.50.1/24"}),
        AttrChange("route", route={"device": "v5", "prefix": "10.0.70.0/24", "next_hop": "10.0.10.1"}),
        AttrChange("route", route={"device": "v1", "prefix": "10.0.70.0/24", "next_hop": "10.0.10.5"}),
    ])
    report = preflight(parse_model(five_nodes_data), delta)
    assert report.failed() == {"C1", "C2", "C3", "C4"}
    assert not report.valid


def test_unresolved_next_hop_warns(five_nodes_data):
    """ФВ-6: a static route to a next hop outside the model gives a warning only."""
    delta = Delta(Phi=[AttrChange("route", route={"device": "v1", "prefix": "0.0.0.0/0", "next_hop": "10.0.10.254"})])
    report = preflight(parse_model(five_nodes_data), delta)
    assert report.valid
    assert [w.kind for w in report.warnings] == ["route"]
    assert "v1: next hop 10.0.10.254 for 0.0.0.0/0" in report.warnings[0].message


def test_report_serialization(five_nodes_data):
    """ФВ-6: the report is available as text and JSON."""
    delta = Delta(Phi=[AttrChange("interface", device="v4", interface="ether3", set={"enabled": False})])
    report = preflight(parse_model(five_nodes_data), delta)
    data = json.loads(report.to_json())
    assert data["decision"] == "rejected"
    assert data["violations"][0]["condition"] == "C1"
    assert data["violations"][0]["nodes"] == ["v5"]
    assert report.to_text().splitlines() == [
        "Decision: rejected", "Violations:", "  C1: nodes unreachable from v1: v5",
    ]


CHANGES = sorted((Path(__file__).parent / "data" / "changes").glob("*.yaml"))


@pytest.mark.parametrize("path", CHANGES, ids=lambda p: p.stem)
def test_incremental_and_full_checks_agree(five_nodes_path, path):
    """ФВ-5, НФВ-2: the incremental check of a change gives the same decision as the full one."""
    M = load_model(five_nodes_path)
    delta = load_delta(path)
    incremental, full = preflight(M, delta), preflight(M, delta, full=True)
    assert incremental.valid == full.valid
    assert incremental.violations == full.violations


def d_delta(data: dict, *changes: AttrChange) -> list[str]:
    target = apply_delta(data, Delta(Phi=list(changes)))
    return [str(d) for d in D_delta(parse_model(data), parse_model(target, check_addresses=False))]


def test_D_delta(five_nodes_data):
    """ФВ-5, НФВ-2: D_delta holds the prefixes whose next hops a change can affect."""
    assert d_delta(five_nodes_data, AttrChange("device", device="v3", set={"stp": {"mode": "none"}})) == []
    assert d_delta(five_nodes_data, AttrChange("interface", device="v5", interface="eth1",
                                               set={"ipv4": "10.0.10.6/24"})) == ["10.0.50.0/24"]
    assert d_delta(five_nodes_data, AttrChange("interface", device="v5", interface="lo",
                                               set={"enabled": False})) == ["10.0.50.0/24"]
    default = AttrChange("route", route={"device": "v2", "prefix": "0.0.0.0/0", "next_hop": "10.0.10.1"})
    assert d_delta(five_nodes_data, default) == ["0.0.0.0/0", "10.0.50.0/24"]


def test_incremental_check_skips_untouched_prefixes(five_nodes_data):
    """НФВ-2: a loop on a prefix the change does not touch is found only by the full check."""
    five_nodes_data["static_routes"].append({"device": "v5", "prefix": "10.0.70.0/24", "next_hop": "10.0.10.1"})
    five_nodes_data["static_routes"].append({"device": "v1", "prefix": "10.0.70.0/24", "next_hop": "10.0.10.5"})
    M = parse_model(five_nodes_data)
    delta = Delta(Phi=[AttrChange("device", device="v3", set={"stp": {"priority": 4096}})])
    assert preflight(M, delta).valid
    assert preflight(M, delta, full=True).failed() == {"C3"}
    assert preflight(M).failed() == {"C3"}
