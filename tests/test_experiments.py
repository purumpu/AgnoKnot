"""Helpers of the experiment scripts in experiments/."""

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


def experiment(name: str, script: str = "run"):
    path = ROOT / "experiments" / name / f"{script}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_{script}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up there
    spec.loader.exec_module(module)
    return module


def test_coverage_is_summed_per_module_with_a_total():
    cov = experiment("coverage")
    files = {
        "src/agnoknot/deploy/waves.py": (100, 10),
        "src/agnoknot/deploy/device.py": (50, 0),
        "src/agnoknot/model/loader.py": (40, 4),
        "src/agnoknot/__init__.py": (0, 0),
    }
    report = {"files": {p: {"summary": {"num_statements": s, "missing_lines": m}} for p, (s, m) in files.items()}}
    assert cov.by_module(report) == [
        {"module": "model", "files": 1, "statements": 40, "missed": 4, "coverage_pct": "90.0"},
        {"module": "deploy", "files": 2, "statements": 150, "missed": 10, "coverage_pct": "93.3"},
        {"module": "total", "files": 4, "statements": 190, "missed": 14, "coverage_pct": "92.6"},
    ]


def test_test_counts_come_from_the_junit_report():
    cov = experiment("coverage")
    junit = ('<testsuites><testsuite name="pytest" tests="12" skipped="2" failures="1" errors="0">'
             '</testsuite></testsuites>')
    assert cov.summary(junit) == {"passed": 9, "skipped": 2, "failed": 1, "errors": 0}


def test_vyos_is_added_to_the_schema_and_the_example_model(monkeypatch):
    """The patched schema admits wan1 on VyOS, and the VyOS template renders it."""
    import json

    import jsonschema
    import yaml
    from jinja2 import Environment, FileSystemLoader, StrictUndefined

    from agnoknot.model import loader, parse_model
    from agnoknot.render.context import device_context

    ext = experiment("extensibility")
    schema = json.loads(ext.schema_with_vyos((ROOT / "src/agnoknot/model/schema.json").read_text()))
    data = loader.read_yaml(ROOT / "inventory")
    data["devices"] = yaml.safe_load(ext.devices_with_vyos((ROOT / "inventory/devices.yaml").read_text()))["devices"]
    patched = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    monkeypatch.setattr(loader, "validator", lambda: patched)
    model = parse_model(data)
    assert model.devices["wan1"].platform == "vyos" and model.devices["wan1"].management.netmiko == "vyos"
    env = Environment(loader=FileSystemLoader(ROOT / "experiments/extensibility/vyos"), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True)
    env.globals["fail"] = lambda message: (_ for _ in ()).throw(ValueError(message))
    text = env.get_template("config.j2").render(device_context(model, "wan1"))
    assert ext.EDITED[0] in text and "set protocols static route '10.0.0.0/16' next-hop '172.16.0.1'" in text


def test_extensibility_diff_is_counted_per_module():
    ext = experiment("extensibility")
    rows = ext.numstat("7\t2\tsrc/agnoknot/model/schema.json\n42\t0\tsrc/agnoknot/render/templates/vyos/config.j2\n"
                       "89\t0\tinventory-vyos/devices.yaml\n")
    assert [(r["area"], r["added"], r["deleted"]) for r in rows] == [
        ("model", 7, 2), ("render", 42, 0), ("inventory-vyos", 89, 0)]


def test_dry_run_must_show_exactly_the_two_manual_changes():
    ext = experiment("extensibility")
    current = ext.manual_changes(f"set system host-name 'wan1'\n{ext.EDITED[0]}\n")
    assert ext.EDITED[1] in current and current.endswith(ext.ADDED + "\n")
    good = f"wan1: +2 -1 delta=0.2\n--- a\n+++ b\n-{ext.ADDED}\n-{ext.EDITED[1]}\n+{ext.EDITED[0]}\n"
    assert ext.found_exactly(good)
    assert not ext.found_exactly(good + "-set service ssh\n")
    assert not ext.found_exactly(good.replace("+2 -1", "+3 -1"))


def test_places_of_deploy_for_a_new_platform_are_found_in_the_code():
    ext = experiment("extensibility")
    gaps = ext.deploy_gaps()
    assert {g["kind"] for g in gaps} == {"reading", "post-check", "line removal", "auto-revert"}
    for g in gaps:
        line = (ROOT / g["file"]).read_text().splitlines()[g["line"] - 1]
        assert g["place"] in line


def test_every_tampering_of_the_journal_is_judged_against_the_chain():
    """Found at the expected number; only the last record removed or rehashed is not found by the chain."""
    jr = experiment("journal")
    records = jr.synthetic(5)
    assert jr.journal.verify(records) is None
    rows = [jr.trial(records, kind, i) for kind in jr.KINDS for i in range(5 - (kind == "swap"))]
    assert all(r["detected"] == bool(r["expected"]) and r["reported"] == r["expected"] for r in rows)
    totals = {t["kind"]: t for t in jr.summary(rows)}
    assert (totals["edit"]["detected"], totals["swap"]["detected"]) == (5, 4)
    assert totals["remove"]["missed_positions"] == totals["rehash"]["missed_positions"] == "5"
    assert jr.trial(records, "rehash", 1)["reported"] == 3


def audit_line(time, kind, path, client_token="", auth=None, error=None, accessor="", data=None):
    import json

    request = {"path": path, "client_token": client_token, "client_token_accessor": accessor}
    entry = {"time": time, "type": kind, "request": {**request, "data": data} if data else request}
    if auth:
        entry["response"] = {"auth": auth}
    if error:
        entry["error"] = error
    return json.dumps(entry)


LOGIN = {"client_token": "hmac-sha256:aa", "accessor": "hmac-sha256:a1", "token_ttl": 900,
         "metadata": {"role_name": "scheduler"}}


def test_tokens_are_followed_through_the_vault_audit_log():
    audit = experiment("security", "audit")
    lines = [
        audit_line("2026-12-08T10:00:00.000000001Z", "response", "auth/approle/login", auth=LOGIN),
        audit_line("2026-12-08T10:00:01Z", "response", "secret/data/lab/devices", "hmac-sha256:aa"),
        audit_line("2026-12-08T10:00:12.5Z", "response", "auth/token/revoke-self", "hmac-sha256:aa"),
        audit_line("2026-12-08T10:00:13Z", "response", "auth/token/lookup-self", "hmac-sha256:aa",
                   error="permission denied"),
        audit_line("2026-12-08T10:01:00Z", "response", "auth/approle/login",
                   auth={**LOGIN, "client_token": "hmac-sha256:bb", "accessor": "hmac-sha256:b1",
                         "metadata": {"role_name": "auditor"}}),
    ]
    trace = []
    rows = audit.tokens(lines, trace=trace)
    assert [(r["role"], r["records"], r["lived_s"], r["within_limit"], r["accepted_after_revoke"],
             r["denied_after_revoke"]) for r in rows] == [("scheduler", 1, "12.50", True, 0, 1),
                                                          ("auditor", 0, "", True, 0, 0)]
    assert audit.tokens(lines, audit.moment("2026-12-08T10:00:30Z"))[0]["role"] == "auditor"
    assert [(n, path, error) for n, _, _, path, error in trace] == [
        (1, "secret/data/lab/devices", ""), (1, "auth/token/revoke-self", ""),
        (1, "auth/token/lookup-self", "permission denied")]
    assert "hmac" not in repr(trace)


@pytest.mark.parametrize("revocation", [
    {"path": "auth/token/revoke-self", "client_token": "hmac-sha256:aa"},
    {"path": "auth/token/revoke-self", "accessor": "hmac-sha256:a1"},  # the record names only the accessor
    {"path": "auth/token/revoke", "client_token": "hmac-sha256:other", "data": {"token": "hmac-sha256:aa"}},
    {"path": "auth/token/revoke-orphan", "client_token": "hmac-sha256:other", "data": {"token": "hmac-sha256:aa"}},
    {"path": "auth/token/revoke-accessor", "client_token": "hmac-sha256:other",
     "data": {"accessor": "hmac-sha256:a1"}},
])
def test_token_revoked_by_each_way_of_vault_is_recognised(revocation):
    audit = experiment("security", "audit")
    revoke = dict(revocation)
    path = revoke.pop("path")
    login = audit_line("2026-12-08T10:00:00Z", "response", "auth/approle/login", auth=LOGIN)
    done = audit_line("2026-12-08T10:00:05Z", "response", path, **revoke)
    failed = audit_line("2026-12-08T10:00:04Z", "response", path, error="permission denied", **revoke)
    used = audit_line("2026-12-08T10:00:06Z", "response", "auth/token/lookup-self", "hmac-sha256:aa",
                      error="permission denied")
    assert audit.tokens([login, failed, done, used])[0]["lived_s"] == "5.00"
    assert audit.tokens([login, failed, used])[0]["revoked"] == ""


def test_scan_finds_real_secret_values_and_patterns_but_never_masked_ones(tmp_path):
    scan = experiment("security", "scan")
    (tmp_path / "netops_password").write_text("Zx9pLm2Qw8Rt\n")
    (tmp_path / "lab.env").write_text("LAB_INIT_USER=admin\nLAB_INIT_PASSWORD=Init-Pass-77\n")
    (tmp_path / "approle" / "engineer").mkdir(parents=True)
    (tmp_path / "approle" / "engineer" / "secret_id").write_text("1f2e3d4c-5b6a-7980\n")
    secrets = scan.lab_secrets(tmp_path)
    assert "netops private key" in secrets["unread"] and secrets["initial password of the images"] == ["Init-Pass-77"]
    text = ("username netops secret <masked>\nx Zx9pLm2Qw8Rt y\n/user add password=\"{password}\"\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    assert scan.search(text, secrets) == [(2, "netops password"), (4, "pattern: private key block")]
    found, planted = scan.control(secrets)
    assert found == planted == 3 + len(scan.PATTERNS)


def test_token_checks_of_every_role(monkeypatch, tmp_path):
    from doubles import FakeVault, make_credentials

    tokens = experiment("security", "tokens")
    vault = FakeVault(make_credentials())
    monkeypatch.setattr("agnoknot.secrets.vault.CLIENT", vault.client)
    for role in tokens.ROLES:
        vault.write_approle(tmp_path, role)
    rows = [r for role in tokens.ROLES for r in tokens.check_role("https://vault", str(tmp_path), role)]
    assert all(r["ok"] for r in rows) and vault.tokens == {}
    assert {(r["role"], r["observed"]) for r in rows if r["check"] == "reads device credentials"} == {
        ("engineer", True), ("scheduler", True), ("auditor", False)}


def test_model_b_of_the_fault_experiment_changes_every_device(tmp_path):
    import shutil

    from agnoknot.drift.report import reference
    from agnoknot.model import load_model
    from doubles import make_credentials

    faults = experiment("faults")
    shutil.copytree(ROOT / "inventory", tmp_path / "inventory")
    devices = tmp_path / "inventory" / "devices.yaml"
    devices.write_text(faults.model_b(devices.read_text()))
    a, b, key = load_model(ROOT / "inventory"), load_model(tmp_path / "inventory"), make_credentials().public_key
    assert all(reference(a, n, key) != reference(b, n, key) for n in a.devices)
    from agnoknot.deploy.waves import split

    faulty = {f.partition(":")[0] for fs in faults.SCENARIOS.values() for f in fs}
    assert faulty <= set(a.devices) and {d.platform for n, d in a.devices.items() if n in faulty} == {
        "ios", "routeros", "linux"}
    first = split(a, sorted(a.devices), faults.WAVE)[0]
    assert set(faults.SCENARIOS["isolation:3"]) == set(first) and set(faults.SCENARIOS["isolation:1"]) < set(first)
    assert 1 / len(first) <= faults.THRESHOLD < 3 / len(first)


def test_cutter_ignores_markers_left_by_an_earlier_run(tmp_path):
    """A marker present at the start cuts nothing; one written later cuts the link of its device."""
    import time

    faults = experiment("faults")
    (tmp_path / "core2.mgmt").write_text("0\n")
    cutter = faults.Cutter(tmp_path)
    links = []
    cutter.netem = lambda name, loss: links.append((name, loss)) or 0
    cutter.start()
    try:
        time.sleep(0.5)
        (tmp_path / "srv1.mgmt").write_text("0\n")
        for _ in range(50):
            if cutter.cuts:
                break
            time.sleep(0.1)
    finally:
        cutter.stop.set()
        cutter.join()
    assert links == [("srv1", 100), ("srv1", 0)]
    assert [c["device"] for c in cutter.cuts] == ["srv1"]


def test_device_state_after_a_faulty_deployment_is_judged_by_two_drifts():
    faults = experiment("faults")
    assert [faults.state(*d) for d in [(0.2, 0.0), (0.0, 0.2), (0.1, 0.2), (None, 0.0)]] == [
        "target", "previous", "other", "unknown"]
    assert (faults.expected("sw1", {"sw1"}, False), faults.expected("br1", {"sw1"}, False),
            faults.expected("br1", {"sw1"}, True)) == ("previous", "target", "previous")
    rows = [{"scenario": "ios:mgmt", "faulty": True, "state": "previous", "result": "as_expected"},
            {"scenario": "ios:mgmt", "faulty": True, "state": "previous", "result": "invalid"},
            {"scenario": "ios:mgmt", "faulty": False, "state": "target", "result": "as_expected"},
            {"scenario": "ios:mgmt", "faulty": False, "state": "other", "result": "unexpected"}]
    assert faults.summary(rows) == [
        {"scenario": "ios:mgmt", "devices": "faulty", "results": 1, "as_expected": 1,
         "target": 0, "previous": 1, "other": 0, "unknown": 0, "invalid": 1},
        {"scenario": "ios:mgmt", "devices": "other", "results": 2, "as_expected": 1,
         "target": 1, "previous": 0, "other": 1, "unknown": 0, "invalid": 0}]


UNREADABLE = "IncompleteOutput: '/export terse': the prompt of the device is inside the output"


@pytest.mark.parametrize("kind, outcome, cut, reason", [
    ("postcheck", {"status": "rolled_back", "errors": ["injected fault"]}, False, None),
    ("command", {"status": "rolled_back", "errors": ["% Invalid input detected at '^' marker."]}, False, None),
    ("command", {"status": "rolled_back", "errors": ["bad command name agnoknot-injected-fault (line 1 column 2)"]},
     False, None),
    ("mgmt", {"status": "rolled_back", "errors": ["post-check: NetmikoTimeoutException: TCP connection\n failed"]},
     True, None),
    ("postcheck", {"status": "unreachable", "errors": [UNREADABLE]}, False, f"fault not injected: unreachable: {UNREADABLE}"),
    ("mgmt", {"status": "unreachable", "errors": [UNREADABLE]}, False, f"fault not injected: unreachable: {UNREADABLE}"),
    ("mgmt", {"status": "confirmed", "errors": []}, False, "fault not injected: confirmed: no error"),
])
def test_faulty_device_counts_only_if_its_status_shows_the_injected_fault(kind, outcome, cut, reason):
    assert experiment("faults").not_injected(kind, outcome, cut) == reason


def test_device_result_keeps_the_reason_of_an_unread_drift_and_of_an_invalid_fault():
    faults = experiment("faults")
    assert faults.kinds(["dist1:mgmt", "br1", "srv1:command"]) == {"dist1": "mgmt", "br1": "postcheck",
                                                                    "srv1": "command"}
    row = faults.device_row("routeros:postcheck", 1, "dist1", {"status": "rolled_back", "errors": ["injected fault"]},
                            {"dist1": "postcheck"}, False, set(), ({"dist1": None}, {"dist1": UNREADABLE}),
                            ({"dist1": 0.2143}, {}))
    assert (row["state"], row["result"], row["reason"]) == ("unknown", "unexpected", f"drift A: {UNREADABLE}")
    row = faults.device_row("routeros:mgmt", 4, "dist1", {"status": "unreachable", "errors": [UNREADABLE]},
                            {"dist1": "mgmt"}, False, set(), ({"dist1": 0.0}, {}), ({"dist1": 0.2143}, {}))
    assert (row["state"], row["result"], row["reason"]) == (
        "previous", "invalid", f"fault not injected: unreachable: {UNREADABLE}")
    row = faults.device_row("ios:mgmt", 1, "sw1", {"status": "confirmed", "errors": []}, {"core2": "mgmt"}, False,
                            {"core2"}, ({}, {"*": "drift exited with 13: boom"}), ({"sw1": 0.0}, {}))
    assert (row["state"], row["result"], row["reason"]) == ("unknown", "unexpected", "drift A: drift exited with 13: boom")


def test_restore_of_a_is_checked_by_a_drift_and_tried_once_more(tmp_path):
    faults = experiment("faults")
    lab = faults.Lab.__new__(faults.Lab)
    deployed, drifts = [], [({"br1": None, "sw1": 0.0}, {"br1": UNREADABLE}), ({"br1": 0.0, "sw1": 0.0}, {})]
    lab.deploy = lambda branch, faults_, log: deployed.append(log.name) or (0, 1.0, {})
    lab.drift = lambda branch: drifts.pop(0)
    assert lab.restore(tmp_path / "x-restore.log") == [f"attempt 1: br1: {UNREADABLE}"]
    assert deployed == ["x-restore.log", "x-restore-again.log"]
    drifts[:] = [({"vpn1": 0.22}, {}), ({}, {"*": "drift exited with 1: no json"})]
    with pytest.raises(faults.OutOfSync) as e:
        lab.restore(tmp_path / "y-restore.log")
    assert e.value.args[0] == ["attempt 1: vpn1: delta 0.22", "attempt 2: drift exited with 1: no json"]


def test_drift_changes_cover_every_kind_with_the_level_of_the_requirement():
    from agnoknot.deploy.device import _negation
    from agnoknot.model import load_model

    drift = experiment("drift")
    model = load_model(ROOT / "inventory")
    changes = drift.changes()
    assert {c.kind for c in changes} == set(drift.EXPECTED)
    assert all(c.device in model.devices and c.apply and c.undo for c in changes)
    platforms = {c.kind: set() for c in changes}
    for c in changes:
        platforms[c.kind].add(model.devices[c.device].platform)
    assert platforms["addressing"] == platforms["routes"] == platforms["description"] == {"ios", "routeros", "linux"}
    assert drift.key_hash() != drift.key_hash() and len(drift.key_hash()) == 64
    vty = next(c for c in drift.changes() if c.name == "srv1 vty timeout")
    assert vty.undo == ("line vty", " " + _negation(vty.apply[1].strip(), "linux"))  # the form the system uses


def test_drift_change_is_sent_as_typed_and_judged_by_the_report():
    drift = experiment("drift")

    class Conn:
        sent = []

        def config_mode(self):
            self.sent.append("conf t")

        def exit_config_mode(self):
            self.sent.append("end")

        def send_command_timing(self, line):
            self.sent.append(line)
            return "Do you want to continue? [confirm]" if line.startswith("no username") else ""

    conn = Conn()
    drift.send(conn, "ios", ("no username drift-test",))
    assert conn.sent == ["conf t", "no username drift-test", "", "end"]
    change = drift.changes()[0]
    device = {"level": "critical", "delta": 0.02, "findings": [
        {"side": "+", "level": "critical", "line": "username drift-test privilege 1 nopassword"}]}
    row = drift.judge(change, "ios", device, [], [], 3.1, {"findings": []})
    assert (row["expected"], row["found"], row["result"], row["plus"], row["minus"], row["restored"]) == (
        "critical", "critical", "match", 1, 0, True)
    row = drift.judge(change, "ios", {"error": "timeout", "findings": []}, [], [], 3.1, {"error": "timeout"})
    assert (row["found"], row["result"], row["restored"]) == ("not audited", "mismatch", False)
    refused = "%ERROR: Security policy check failed, configuration can't be applied"
    row = drift.judge(change, "ios", {"level": None, "findings": []}, [refused], [], 3.1, {"findings": []})
    assert (row["result"], row["ok"], row["device_message"], row["restored"]) == ("not_applied", False, refused, True)
    assert drift.summary([row, {"result": "match"}, {"result": "mismatch"}]) == {
        "match": 1, "mismatch": 1, "not_applied": 1, "applied": 2}


def test_refused_change_does_not_fail_the_drift_experiment(monkeypatch, capsys):
    """Exit code 0 when every applied change matches, even if the device refused another one."""
    import csv

    import agnoknot.model

    drift = experiment("drift")
    model = agnoknot.model.load_model(ROOT / "inventory")
    refused = "%ERROR: Security policy check failed, configuration can't be applied"
    chosen = [c for c in drift.changes() if c.name in ("core1 SSH timeout", "core1 description")]
    ssh, description = chosen
    drifted = {}

    def on_device(m, name, lines):
        if lines == ssh.apply:
            return [refused]
        drifted[name] = lines == description.apply
        return []

    def audit(name):
        if drifted.get(name):
            return {"level": "minor", "delta": 0.03, "findings": [{"side": "+", "level": "minor", "line": "x"}]}, 1.0
        return {"level": None, "findings": []}, 1.0

    monkeypatch.setattr(drift, "changes", lambda: chosen)
    monkeypatch.setattr(drift, "on_device", on_device)
    monkeypatch.setattr(drift, "audit", audit)
    monkeypatch.setattr(agnoknot.model, "load_model", lambda path: model)
    assert drift.main([]) == 0
    out = capsys.readouterr()
    rows = {r["change"]: r for r in csv.DictReader(out.out.splitlines())}
    assert {n: r["result"] for n, r in rows.items()} == {"core1 SSH timeout": "not_applied",
                                                        "core1 description": "match"}
    assert rows["core1 SSH timeout"]["device_message"] == refused
    assert "match 1, mismatch 0; not applied by the device 1" in out.err


def test_deployment_time_is_predicted_from_the_smallest_n_of_the_session_by_actual_wave_sizes():
    exp = experiment("deploy")
    assert exp.plan([10, 25], [1, 25], 2) == [(10, 1, 1), (10, 1, 2), (25, 1, 1), (25, 1, 2), (25, 25, 1), (25, 25, 2)]
    text = (ROOT / "inventory-scale" / "devices.yaml").read_text()
    assert exp.model_b(text).count(" rev B") == text.count("description: ") and exp.devices(2) == ["frr01", "frr02"]
    assert exp.wave_sizes(25, 10) == [10, 10, 5] and exp.wave_sizes(50, 25) == [25, 25]

    def run(session, n, k, t0=1.0, state="", extra=0.0):  # waves of t(m) = 7 + 0.5 m, plus extra
        waves = [7 + 0.5 * m + extra for m in exp.wave_sizes(n, k)]
        return {"session": session, "state": state, "n": n, "k": k, "result": "deployed", "t0_s": t0,
                "waves_s": waves, "total_s": t0 + sum(waves)}

    rows = exp.predicted([run("1", 10, 1), run("1", 10, 5), run("1", 25, 10), run("1", 25, 10, 2.0, "II", 1.0),
                          run("2", 10, 5)])
    assert [(r["session"], r["state"], r["n"], r["k"], r["basis"], r["model_s"], r["measured_median_s"])
            for r in rows] == [("1", "", 10, 1, "fitted", 76.0, 76.0), ("1", "", 10, 5, "fitted", 20.0, 20.0),
                               ("1", "", 25, 10, "predicted", 34.5, 34.5), ("1", "II", 25, 10, "predicted", 34.5, 38.5)]
    assert (rows[0]["c"], rows[0]["s"], rows[2]["error_pct"], rows[3]["error_pct"]) == (7.0, 0.5, 0.0, 11.6)


def test_runs_of_a_session_are_added_and_earlier_rows_belong_to_session_1(tmp_path):
    exp = experiment("deploy")
    path = tmp_path / "deploy_runs.csv"
    path.write_text("n,k,repeat,model,exit_code,result,t0_s,waves_s,total_s,wall_s,changed\n"
                    "10,5,1,B,0,deployed,0.59,10.8 10.8,22.19,26.1,10\n"
                    "50,5,4,B,0,deployed,0.89,12.3,13.19,14.0,50\n"
                    "50,10,2,B,0,deployed,0.3,10.6,10.9,12.0,50\n")
    old = exp.load_runs(path)
    assert [(r["session"], r["state"], r["waves_s"]) for r in old] == [
        ("1", "I", [10.8, 10.8]), ("1", "II", [12.3]), ("1", "III", [10.6])]
    new = {**old[0], "session": "2", "state": "", "load_before": 0.5, "mhz_before": 2400, "power_before": "ac"}
    exp.write_runs(path, old + [new])
    again = exp.load_runs(path)
    assert [r["session"] for r in again] == ["1", "1", "1", "2"] and again[:3] == old
    assert (again[3]["state"], again[3]["load_before"], again[3]["power_before"]) == ("", "0.5", "ac")


def test_host_state_is_read_from_proc_and_the_mains_supply(tmp_path):
    exp = experiment("deploy")
    proc, supplies = tmp_path / "proc", tmp_path / "power"
    proc.mkdir()
    (proc / "loadavg").write_text("2.02 1.36 1.13 4/1804 10\n")
    (proc / "cpuinfo").write_text("cpu MHz\t\t: 1000.000\nmodel name\t: x\ncpu MHz\t\t: 2000.500\n")
    assert exp.host_state(proc, supplies) == {"load": 2.02, "mhz": 1500, "power": ""}
    for name, kind, online in (("ACAD", "Mains", "0"), ("BAT1", "Battery", None)):
        (supplies / name).mkdir(parents=True)
        (supplies / name / "type").write_text(kind + "\n")
        if online is not None:
            (supplies / name / "online").write_text(online + "\n")
    assert exp.host_state(proc, supplies)["power"] == "battery"
    (supplies / "ACAD" / "online").write_text("1\n")
    assert exp.host_state(proc, supplies)["power"] == "ac"


def test_compatibility_is_counted_per_platform_from_the_journal():
    compat = experiment("compat")
    platform_of = compat.platforms()
    assert platform_of["sw1"] == "Cisco IOS XE (IOL L2)" and platform_of["br1"] == "MikroTik RouterOS 7 (CHR)"
    assert "lan1" not in platform_of and "vault" not in platform_of and len(platform_of) == 9
    records = [
        {"operation": "dry-run", "outcome": {"core1": {"status": "planned", "errors": []},
                                             "srv1": {"status": "unchanged", "errors": ["x"]}}},
        {"operation": "deploy", "outcome": {"core1": {"status": "confirmed"}, "br1": {"status": "rolled_back"},
                                            "srv1": {"status": "unreachable"}, "sw1": {"status": "not_started"}}},
        {"operation": "drift", "report": "r1"}, {"operation": "drift", "report": "missing"},
    ]
    reports = {"r1": {"devices": [{"device": "core1", "error": None}, {"device": "br1", "error": "timeout"}]}}
    rows = {r["platform"]: r for r in compat.tally(records, reports, platform_of)}
    ios, chr_, frr = rows["Cisco IOS XE (IOL L3)"], rows["MikroTik RouterOS 7 (CHR)"], rows["Linux + FRR"]
    assert (ios["devices"], ios["dry_run_ok"], ios["deploy_ok"], ios["audit_ok"], ios["audit_total"]) == (2, 1, 1, 1, 1)
    assert (chr_["deploy_rolled_back"], chr_["audit_ok"], chr_["audit_total"]) == (1, 0, 1)
    assert (frr["dry_run_ok"], frr["dry_run_total"], frr["deploy_failed"]) == (0, 1, 1)
    assert rows["Cisco IOS XE (IOL L2)"]["deploy_failed"] == 0
