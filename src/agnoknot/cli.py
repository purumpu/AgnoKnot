"""Command line interface; every command works offline on files."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from agnoknot.drift import compare
from agnoknot.model import ModelError, load_model, parse_model, read_yaml, read_yaml_at
from agnoknot.render import RenderError, render_device
from agnoknot.verify import DeltaError, diff, load_delta, preflight

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Configuration management of a heterogeneous network.")

ModelPath = Annotated[Path, typer.Option("--model", "-m", help="Model file or directory.")]
Devices = Annotated[Optional[list[str]], typer.Option("--device", "-d", help="Only these devices.")]


def fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


def load(path: Path):
    try:
        return load_model(path)
    except (ModelError, OSError) as exc:
        raise fail(f"Model is invalid:\n{exc}")


def selected(model, devices: list[str] | None) -> list[str]:
    unknown = sorted(set(devices or ()) - set(model.devices))
    if unknown:
        raise fail(f"Unknown devices: {', '.join(unknown)}")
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
