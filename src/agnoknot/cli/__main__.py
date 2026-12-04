"""Command line interface.

validate, verify, render and diff work offline on files. The other commands log in to Vault with
the AppRole of the caller, take the role from the token policy and refuse an operation the role
does not allow; every such command leaves a record in the operation journal.
"""

from __future__ import annotations

import json as _json
from pathlib import Path
from typing import Annotated, Optional

import typer

from agnoknot.cli import journal as oplog
from agnoknot.cli.roles import allowed
from agnoknot.deploy import collect
from agnoknot.drift import compare
from agnoknot.drift import report as drift_report
from agnoknot.model import ModelError, head_commit, load_model, parse_model, read_yaml, read_yaml_at
from agnoknot.render import RenderError, render_device
from agnoknot.secrets import VaultUnavailable, login, read_credentials, revoke, role_of
from agnoknot.verify import DeltaError, diff, load_delta, preflight

# Exit codes shared by the commands; drift has its own range 10-13.
OK, REJECTED, USAGE, VAULT, DENIED = 0, 1, 2, 3, 4
PARTIAL, STOPPED, INTERVENTION = 5, 6, 7
BROKEN = 1  # journal verify: the chain is broken

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Configuration management of a heterogeneous network.")
journal_app = typer.Typer(no_args_is_help=True, help="Operation journal.")
app.add_typer(journal_app, name="journal")
report_app = typer.Typer(no_args_is_help=True, help="Saved drift reports.")
app.add_typer(report_app, name="report")

ModelPath = Annotated[Path, typer.Option("--model", "-m", help="Model file or directory.")]
Devices = Annotated[Optional[list[str]], typer.Option("--device", "--devices", "-d", help="Only these devices.")]
VaultAddr = Annotated[str, typer.Option("--vault", envvar="VAULT_ADDR", help="Vault address.")]
AppRoleDir = Annotated[Path, typer.Option(
    "--approle", envvar="AGNOKNOT_APPROLE", help="Directory with role_id and secret_id of the caller.")]
JournalPath = Annotated[Path, typer.Option("--journal", envvar="AGNOKNOT_JOURNAL", help="Operation journal.")]
ReportsDir = Annotated[Path, typer.Option("--reports", envvar="AGNOKNOT_REPORTS", help="Directory of drift reports.")]
Json = Annotated[bool, typer.Option("--json", help="Print JSON.")]

DEFAULT_VAULT = "http://10.255.0.5:8200"
DEFAULT_APPROLE = Path("/run/approle/engineer")
DEFAULT_JOURNAL = Path("lab/logs/journal.jsonl")
DEFAULT_REPORTS = Path("lab/logs/reports")


def fail(message: str, code: int = 1) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


def authorize(operation: str, vault: str, approle: Path, journal: Path):
    """Log in to Vault and check the role; on failure record the event and exit with 3 or 4.

    Returns the Vault client (its token is revoked by the caller) and the role.
    """
    try:
        client = login(vault, approle)
        role = role_of(client)
    except VaultUnavailable as exc:
        oplog.append(journal, {"operation": operation, "role": None, "result": "vault_unavailable",
                               "details": str(exc)})
        raise fail(f"Vault is unavailable or denies access, nothing was done: {exc}", VAULT)
    if not allowed(role, operation):
        revoke(client)
        oplog.append(journal, {"operation": operation, "role": role, "result": "denied"})
        raise fail(f"The role {role} may not run {operation}", DENIED)
    return client, role


def load(path: Path, code: int = 1):
    try:
        return load_model(path)
    except (ModelError, OSError) as exc:
        raise fail(f"Model is invalid:\n{exc}", code)


def selected(model, devices: list[str] | None, code: int = 1) -> list[str]:
    unknown = sorted(set(devices or ()) - set(model.devices))
    if unknown:
        raise fail(f"Unknown devices: {', '.join(unknown)}", code)
    return sorted(devices) if devices else sorted(model.devices)


@app.command()
def validate(model: ModelPath = Path("inventory")):
    """Check the model against the schema, identifiers and addressing."""
    m = load(model)
    typer.echo(f"Model is valid: {len(m.devices)} devices, {len(m.links)} links, {len(m.vlans)} VLANs")


@app.command()
def verify(
    model: ModelPath = Path("inventory"),
    change: Annotated[Optional[Path], typer.Option(help="Change file Delta applied to the model.")] = None,
    base: Annotated[str, typer.Option(help="Git commit the working model is compared with.")] = "HEAD",
    json: Annotated[bool, typer.Option("--json", help="Print the report as JSON.")] = False,
    full: Annotated[bool, typer.Option(
        "--full", help="Check forwarding loops for every prefix, not only those Delta touches.")] = False,
):
    """Pre-flight check of a change: Valid(Delta) = C1 and C2 and C3 and C4.

    By default Delta is the difference between the model in commit BASE and the working copy;
    with --change Delta is read from a file and applied to the working model.
    Forwarding loops (C3) are checked only for prefixes the change touches, unless --full is given.
    """
    try:
        if change is not None:
            current, delta = load_model(model, check_addresses=False), load_delta(change)
        else:
            old, new = read_yaml_at(model, base), read_yaml(model)
            current, delta = parse_model(old, check_addresses=False), diff(old, new)
    except ModelError as exc:
        raise fail(f"Cannot read the model:\n{exc}")
    except (DeltaError, OSError) as exc:
        raise fail(f"Cannot read the change: {exc}")

    report = preflight(current, delta, full=full)
    if json:
        typer.echo(report.to_json())
    else:
        source = change if change is not None else f"{base} -> working copy"
        typer.echo(f"Change ({source}): {len(delta.E_plus)} links added, {len(delta.E_minus)} removed, "
                   f"{len(delta.Phi)} attribute changes")
        typer.echo(report.to_text())
    if not report.valid:
        raise typer.Exit(1)


@app.command()
def render(
    model: ModelPath = Path("inventory"),
    device: Devices = None,
    output: Annotated[Optional[Path], typer.Option("--output", "-o", help="Write <device>.cfg files here.")] = None,
):
    """Generate intended configurations from the model."""
    m = load(model)
    try:
        configs = {n: render_device(m, n) for n in selected(m, device)}
    except RenderError as exc:
        raise fail(f"Cannot render: {exc}")
    if output is None:
        for name, text in configs.items():
            if len(configs) > 1:
                typer.echo(f"### {name}")
            typer.echo(text, nl=False)
        return
    output.mkdir(parents=True, exist_ok=True)
    for name, text in configs.items():
        (output / f"{name}.cfg").write_text(text, encoding="utf-8")
    typer.echo(f"Wrote {len(configs)} configurations to {output}")


@app.command("diff")
def diff_command(
    running: Annotated[Path, typer.Argument(help="Directory with current configurations, <device>.<ext>.")],
    model: ModelPath = Path("inventory"),
    device: Devices = None,
):
    """Compare current configurations with the intended ones (Dry-Run on saved files).

    Exit code 1 means that at least one device differs or has no current configuration.
    """
    m = load(model)
    differs = False
    for name in selected(m, device):
        files = sorted(running.glob(f"{name}.*"))
        if not files:
            typer.echo(f"{name}: no current configuration in {running}")
            differs = True
            continue
        dev = m.devices[name]
        try:
            intended = render_device(m, name)
        except RenderError as exc:
            raise fail(f"Cannot render: {exc}")
        result = compare(files[0].read_text(encoding="utf-8"), intended, dev.platform, name,
                         dev.management.interface if dev.management else None)
        typer.echo(result.to_text())
        differs = differs or not result.in_sync
    if differs:
        raise typer.Exit(1)


def credentials(client, operation: str, role: str, journal: Path):
    """Device credentials from Vault; on failure record the event and exit with 3 before any device is contacted."""
    try:
        return read_credentials(client)
    except VaultUnavailable as exc:
        oplog.append(journal, {"operation": operation, "role": role, "result": "vault_unavailable",
                               "details": str(exc)})
        raise fail(f"Vault is unavailable or denies access, no device was contacted: {exc}", VAULT)


@app.command("drift")
def drift_command(
    model: ModelPath = Path("inventory"),
    device: Devices = None,
    json: Json = False,
    vault: VaultAddr = DEFAULT_VAULT,
    approle: AppRoleDir = DEFAULT_APPROLE,
    journal: JournalPath = DEFAULT_JOURNAL,
    reports: ReportsDir = DEFAULT_REPORTS,
):
    """Audit configuration drift of the devices against the model.

    Exit code: 0 no drift, 10 minor, 11 significant, 12 critical, 13 a device was not audited.
    The report is saved in the reports directory and its id recorded in the journal.
    """
    client, role = authorize("drift", vault, approle, journal)
    try:
        m = load(model, USAGE)
        names = selected(m, device, USAGE)
        creds = credentials(client, "drift", role, journal)
        try:
            fetched = collect.fetch(m, names, creds, accounts=True)
        except ValueError as exc:
            raise fail(str(exc), USAGE)
    finally:
        revoke(client)

    devices = []
    for f in fetched:
        if not f.ok:
            devices.append(drift_report.DeviceDrift(f.device, m.devices[f.device].platform, error=f.error))
            continue
        running = creds.redact(f.text)
        accounts = [creds.redact(a) for a in f.accounts]
        devices.append(drift_report.audit(m, f.device, running, accounts, creds.public_key))
    rep = drift_report.new_report(devices, role, head_commit(model))
    drift_report.save(rep, reports)
    oplog.append(journal, {"operation": "drift", "role": role, "result": rep.result, "report": rep.id,
                           "commit": rep.commit, "devices": names, "delta": round(rep.delta, 4)})
    typer.echo(_json.dumps(rep.to_dict(), ensure_ascii=False, indent=2) if json else rep.to_text())
    raise typer.Exit(rep.exit_code)


def _read_report(reports: Path, report_id: str):
    try:
        return drift_report.load(reports, report_id)
    except drift_report.ReportError as exc:
        raise fail(str(exc), USAGE)


@report_app.command("list")
def report_list(
    vault: VaultAddr = DEFAULT_VAULT,
    approle: AppRoleDir = DEFAULT_APPROLE,
    journal: JournalPath = DEFAULT_JOURNAL,
    reports: ReportsDir = DEFAULT_REPORTS,
):
    """List saved drift reports, oldest first; no device is contacted."""
    client, _ = authorize("report", vault, approle, journal)
    revoke(client)
    try:
        found = drift_report.saved(reports)
    except drift_report.ReportError as exc:
        raise fail(str(exc), USAGE)
    for r in found:
        audited = sum(not d.error for d in r.devices)
        typer.echo(f"{r.id} {r.time} role={r.role or '-'} result={r.result} delta={r.delta:.3f} "
                   f"devices={audited}/{len(r.devices)}")


@report_app.command("show")
def report_show(
    report_id: Annotated[str, typer.Argument(metavar="ID", help="Report id, as report list prints it.")],
    json: Json = False,
    vault: VaultAddr = DEFAULT_VAULT,
    approle: AppRoleDir = DEFAULT_APPROLE,
    journal: JournalPath = DEFAULT_JOURNAL,
    reports: ReportsDir = DEFAULT_REPORTS,
):
    """Show a saved drift report; no device is contacted."""
    client, _ = authorize("report", vault, approle, journal)
    revoke(client)
    rep = _read_report(reports, report_id)
    typer.echo(_json.dumps(rep.to_dict(), ensure_ascii=False, indent=2) if json else rep.to_text())


def _read_journal(path: Path) -> list[dict]:
    try:
        return oplog.read(path)
    except oplog.JournalError as exc:
        raise fail(f"Journal {path}: {exc}", USAGE)


@journal_app.command("show")
def journal_show(
    last: Annotated[int, typer.Option(help="Only the last N records; 0 shows all.")] = 0,
    vault: VaultAddr = DEFAULT_VAULT,
    approle: AppRoleDir = DEFAULT_APPROLE,
    journal: JournalPath = DEFAULT_JOURNAL,
):
    """Show the operation journal, one line per record."""
    client, _ = authorize("journal", vault, approle, journal)
    revoke(client)
    records = _read_journal(journal)
    for r in records[-last:] if last else records:
        devices = ",".join(r.get("devices") or []) or "-"
        report = f" report={r['report']}" if r.get("report") else ""
        typer.echo(f"{r.get('time')} {r.get('operation')} role={r.get('role') or '-'} "
                   f"result={r.get('result')} commit={(r.get('commit') or '-')[:12]} devices={devices}{report}")


@journal_app.command("verify")
def journal_verify(
    vault: VaultAddr = DEFAULT_VAULT,
    approle: AppRoleDir = DEFAULT_APPROLE,
    journal: JournalPath = DEFAULT_JOURNAL,
):
    """Check the hash chain of the journal: exit 0 if intact, 1 if a record was changed, removed or moved."""
    client, role = authorize("journal", vault, approle, journal)
    revoke(client)
    records = _read_journal(journal)
    broken = oplog.verify(records)
    oplog.append(journal, {"operation": "journal verify", "role": role, "result": "broken" if broken else "intact",
                           "details": f"record {broken[0]}: {broken[1]}" if broken else f"{len(records)} records"})
    if broken:
        raise fail(f"Journal is broken at record {broken[0]} of {len(records)}: {broken[1]}", BROKEN)
    typer.echo(f"Journal is intact: {len(records)} records")


if __name__ == "__main__":
    app()
