"""Operation journal with a hash chain, roles of the actors and the commands journal show / verify."""

import json

import pytest
from typer.testing import CliRunner

import agnoknot.cli.__main__ as cli
from agnoknot.cli import journal
from agnoknot.cli.roles import ALLOWED, allowed
from doubles import FakeVault, make_credentials

runner = CliRunner()


def filled(path, n=4):
    for i in range(n):
        journal.append(path, {"operation": "deploy", "role": "engineer", "result": "deployed",
                              "commit": f"c{i}", "devices": ["core1"], "durations": {"t0": 1.5}})
    return path


def rewrite(path, records):
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records))


def test_records_are_chained(tmp_path):
    path = filled(tmp_path / "logs" / "journal.jsonl")
    records = journal.read(path)
    assert records[0]["prev_hash"] == journal.GENESIS
    assert all(b["prev_hash"] == a["hash"] for a, b in zip(records, records[1:]))
    assert all(r["hash"] == journal.digest(r) and "time" in r for r in records)
    assert journal.verify(records) is None


@pytest.mark.parametrize("tamper, number, reason", [
    (lambda rs: rs[1].update(result="stopped"), 2, "changed"),
    (lambda rs: rs.pop(1), 2, "broken"),
    (lambda rs: rs.insert(1, rs.pop(2)), 2, "broken"),
    (lambda rs: rs[2].update(commit="x", hash=journal.digest({**rs[2], "commit": "x"})), 4, "broken"),
])
def test_any_tampering_is_detected(tmp_path, tamper, number, reason):
    """Changing, removing or moving a record, even with its hash recomputed, breaks the chain."""
    path = filled(tmp_path / "journal.jsonl")
    records = journal.read(path)
    tamper(records)
    rewrite(path, records)
    found = journal.verify(journal.read(path))
    assert found[0] == number and reason in found[1]


def test_unreadable_journal(tmp_path):
    with pytest.raises(journal.JournalError, match="cannot read"):
        journal.read(tmp_path / "none.jsonl")
    (tmp_path / "bad.jsonl").write_text('{"a": 1}\n\nnot json\n')
    with pytest.raises(journal.JournalError, match="line 3"):
        journal.read(tmp_path / "bad.jsonl")
    (tmp_path / "list.jsonl").write_text("[1]\n")
    with pytest.raises(journal.JournalError, match="not a record"):
        journal.read(tmp_path / "list.jsonl")


def test_base_is_the_last_fully_deployed_commit(tmp_path):
    path = tmp_path / "journal.jsonl"
    assert journal.last_deployed_commit([]) is None
    journal.append(path, {"operation": "deploy", "result": "deployed", "commit": "a"})
    for result in ("partially_deployed", "stopped", "rejected"):
        journal.append(path, {"operation": "deploy", "result": result, "commit": result})
    journal.append(path, {"operation": "dry-run", "result": "deployed", "commit": "d"})
    assert journal.last_deployed_commit(journal.read(path)) == "a"


def test_role_matrix_follows_the_actors():
    assert ALLOWED["engineer"] == {"dry-run", "deploy", "drift", "rollback", "report"}
    assert ALLOWED["scheduler"] == {"drift", "report"}
    assert ALLOWED["auditor"] == {"journal", "report"}
    assert not allowed("nobody", "report")


@pytest.fixture
def vault(monkeypatch):
    fake = FakeVault(make_credentials())
    monkeypatch.setattr("agnoknot.secrets.vault.CLIENT", fake.client)
    return fake


def run(*args):
    return runner.invoke(cli.app, [str(a) for a in args])


def opts(vault, tmp_path, role):
    return ["--vault", "https://vault", "--approle", vault.write_approle(tmp_path / "approle", role),
            "--journal", tmp_path / "journal.jsonl"]


def test_auditor_verifies_and_shows_the_journal(vault, tmp_path):
    filled(tmp_path / "journal.jsonl", 2)
    result = run("journal", "verify", *opts(vault, tmp_path, "auditor"))
    assert result.exit_code == 0 and "intact: 2 records" in result.output
    last = journal.read(tmp_path / "journal.jsonl")[-1]
    assert (last["operation"], last["role"], last["result"]) == ("journal verify", "auditor", "intact")
    shown = run("journal", "show", "--last", "1", *opts(vault, tmp_path, "auditor"))
    assert shown.exit_code == 0 and "journal verify role=auditor result=intact" in shown.output
    assert vault.tokens == {}


def test_broken_journal_exits_with_1(vault, tmp_path):
    path = filled(tmp_path / "journal.jsonl", 3)
    records = journal.read(path)
    records[0]["devices"] = ["core2"]
    rewrite(path, records)
    result = run("journal", "verify", *opts(vault, tmp_path, "auditor"))
    assert result.exit_code == cli.BROKEN and "broken at record 1 of 3" in result.output
    assert journal.read(path)[-1]["result"] == "broken"


def test_missing_journal_exits_with_2(vault, tmp_path):
    result = run("journal", "show", *opts(vault, tmp_path, "auditor"))
    assert result.exit_code == cli.USAGE


@pytest.mark.parametrize("role", ["engineer", "scheduler"])
def test_role_without_journal_access_is_refused_and_recorded(vault, tmp_path, role):
    result = run("journal", "verify", *opts(vault, tmp_path, role))
    assert result.exit_code == cli.DENIED and f"role {role} may not run journal" in result.output
    record = journal.read(tmp_path / "journal.jsonl")[-1]
    assert (record["role"], record["result"]) == (role, "denied") and vault.tokens == {}


def test_token_whose_role_cannot_be_read_is_revoked(vault, tmp_path):
    vault.roles["auditor"] = ("role-auditor", "secret-auditor", ["agnoknot-auditor", "agnoknot-engineer"])
    result = run("journal", "show", *opts(vault, tmp_path, "auditor"))
    assert result.exit_code == cli.VAULT and "exactly one" in result.output
    assert vault.logins == 1 and vault.tokens == {}


def test_unavailable_vault_exits_with_3_and_is_recorded(vault, tmp_path):
    vault.up = False
    result = run("journal", "show", *opts(vault, tmp_path, "auditor"))
    assert result.exit_code == cli.VAULT and "nothing was done" in result.output
    record = journal.read(tmp_path / "journal.jsonl")[-1]
    assert record["result"] == "vault_unavailable" and record["role"] is None
