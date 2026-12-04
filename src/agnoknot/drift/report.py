"""Drift audit of the devices against the model; reports are saved as JSON and read back without devices."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from agnoknot.drift.classify import CRITICAL, MINOR, SIGNIFICANT, Finding, classify, highest
from agnoknot.drift.compare import compare_lines
from agnoknot.drift.normalize import normalize, routeros_accounts
from agnoknot.model import Model
from agnoknot.render import render_device
from agnoknot.render.context import SECRET
from agnoknot.secrets import public_key_info

# Exit codes of drift: the most critical class found; an unaudited device outranks them all.
EXIT = {None: 0, MINOR: 10, SIGNIFICANT: 11, CRITICAL: 12}
INCOMPLETE = 13
REPORT_ID = re.compile(r"\d{8}-\d{6}(-\d+)?")


class ReportError(Exception):
    pass


def reference(model: Model, name: str, public_key: str) -> str:
    """Intended configuration with the expected key-hash of the automation key (SHA-256 of the key blob)."""
    digest = public_key_info(public_key)["sha256_hex"]
    return re.sub(rf"(key-hash \S+) {re.escape(SECRET)}", rf"\g<1> {digest}", render_device(model, name))


def expected_accounts(model: Model, public_key: str) -> list[str]:
    """RouterOS accounts the model expects: every user of the model with the key from Vault."""
    key = public_key_info(public_key)
    lines = []
    for user in model.services.get("users", []):
        lines.append(f"/user add group=full name={user}")
        lines.append(f"/user ssh-keys add bits={key['bits']} fingerprint=SHA256:{key['sha256']} "
                     f"key-type={key['type']} user={user}")
    return sorted(lines)


@dataclass
class DeviceDrift:
    device: str
    platform: str
    L_ref: int = 0
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def delta(self) -> float:
        """Drift degree (|L+| + |L-|) / |L_ref|."""
        return len(self.findings) / max(self.L_ref, 1)

    @property
    def level(self) -> str | None:
        return highest(f.level for f in self.findings)


def audit(model: Model, name: str, running: str, accounts: list[str], public_key: str) -> DeviceDrift:
    """Compare the running configuration of a device with the reference and classify the difference.

    accounts are the outputs of '/user print terse' and '/user ssh-keys print terse' on RouterOS.
    """
    dev = model.devices[name]
    mgmt = dev.management.interface if dev.management else None
    actual = normalize(running, dev.platform, mgmt, key_hash=False)
    intended = normalize(reference(model, name, public_key), dev.platform, mgmt, key_hash=False)
    if dev.platform == "routeros":
        actual += routeros_accounts(*accounts)
        intended += expected_accounts(model, public_key)
    result = compare_lines(actual, intended, name)
    unused = set(dev.ports) - set(dev.interfaces) - {mgmt}
    return DeviceDrift(name, dev.platform, result.L_ref, classify(result, dev.platform, unused))


@dataclass
class DriftReport:
    id: str
    time: str
    role: str | None
    commit: str | None
    devices: list[DeviceDrift]

    @property
    def incomplete(self) -> bool:
        return any(d.error for d in self.devices)

    @property
    def level(self) -> str | None:
        return highest(d.level for d in self.devices if d.level)

    @property
    def result(self) -> str:
        return "incomplete" if self.incomplete else self.level or "none"

    @property
    def exit_code(self) -> int:
        return INCOMPLETE if self.incomplete else EXIT[self.level]

    @property
    def delta(self) -> float:
        """Drift degree of the network: all differing lines over all reference lines of the audited devices."""
        audited = [d for d in self.devices if not d.error]
        return sum(len(d.findings) for d in audited) / max(sum(d.L_ref for d in audited), 1)

    def to_dict(self) -> dict:
        data = asdict(self)
        for dev, raw in zip(self.devices, data["devices"]):
            raw.update(delta=round(dev.delta, 4), level=dev.level)
        data.update(result=self.result, delta=round(self.delta, 4))
        return data

    @classmethod
    def from_dict(cls, data: dict) -> DriftReport:
        devices = [DeviceDrift(d["device"], d["platform"], d["L_ref"], [Finding(**f) for f in d["findings"]],
                               d["error"]) for d in data["devices"]]
        return cls(data["id"], data["time"], data["role"], data["commit"], devices)

    def to_text(self) -> str:
        commit = (self.commit or "-")[:12]
        lines = [f"Drift report {self.id}: {self.result}, delta={self.delta:.3f}, commit {commit}, role {self.role}"]
        for d in self.devices:
            if d.error:
                lines.append(f"{d.device}: not audited: {d.error}")
            elif not d.findings:
                lines.append(f"{d.device}: in sync")
            else:
                plus = sum(f.side == "+" for f in d.findings)
                lines.append(f"{d.device}: {d.level} +{plus} -{len(d.findings) - plus} delta={d.delta:.3f}")
                lines += [f"  {f.side} {f.level:<11} {f.line}" for f in d.findings]
        return "\n".join(lines)


def new_report(devices: list[DeviceDrift], role: str | None, commit: str | None) -> DriftReport:
    now = datetime.now().astimezone()
    return DriftReport(now.strftime("%Y%m%d-%H%M%S"), now.isoformat(timespec="seconds"), role, commit, devices)


def save(report: DriftReport, directory: Path) -> Path:
    """Write the report as <id>.json; a report of the same second gets a numbered id."""
    directory.mkdir(parents=True, exist_ok=True)
    base, n = report.id, 1
    while True:
        path = directory / f"{report.id}.json"
        try:
            with path.open("x", encoding="utf-8") as f:
                f.write(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n")
            return path
        except FileExistsError:
            n += 1
            report.id = f"{base}-{n}"


def load(directory: Path, report_id: str) -> DriftReport:
    if not REPORT_ID.fullmatch(report_id):
        raise ReportError(f"{report_id!r} is not a report id")
    path = directory / f"{report_id}.json"
    try:
        return DriftReport.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except OSError:
        raise ReportError(f"no report {report_id} in {directory}") from None
    except (ValueError, KeyError, TypeError) as exc:
        raise ReportError(f"report {report_id} is damaged: {exc}") from None


def saved(directory: Path) -> list[DriftReport]:
    """All reports of the directory, oldest first."""
    ids = sorted(p.stem for p in directory.glob("*.json") if REPORT_ID.fullmatch(p.stem)) if directory.is_dir() else []
    return [load(directory, i) for i in ids]
