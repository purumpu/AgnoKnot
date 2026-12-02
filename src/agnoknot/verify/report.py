"""Verification report: violated conditions and warnings (ФВ-6)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Violation:
    """A violated condition: schema, C1, C2, C3 or C4."""

    condition: str
    message: str
    nodes: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    vlan: int | None = None
    prefix: str | None = None


@dataclass(frozen=True)
class TopologyWarning:
    """A finding that does not block the change."""

    kind: str
    message: str
    nodes: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    vlan: int | None = None


@dataclass
class Report:
    violations: list[Violation] = field(default_factory=list)
    warnings: list[TopologyWarning] = field(default_factory=list)
    bridges: list[str] = field(default_factory=list)
    vlans: dict[int, dict[str, Any]] = field(default_factory=dict)

    @property
    def valid(self) -> bool:
        """Valid(Delta) = C1 and C2 and C3 and C4, given a schema-valid target model."""
        return not self.violations

    @property
    def decision(self) -> str:
        return "admitted" if self.valid else "rejected"

    def failed(self) -> set[str]:
        return {v.condition for v in self.violations}

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "decision": self.decision,
            "violations": [asdict(v) for v in self.violations],
            "warnings": [asdict(w) for w in self.warnings],
            "bridges": self.bridges,
            "vlans": {str(w): info for w, info in self.vlans.items()},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_text(self) -> str:
        lines = [f"Decision: {self.decision}"]
        if self.violations:
            lines.append("Violations:")
            lines += [f"  {v.condition}: {v.message}" for v in self.violations]
        if self.warnings:
            lines.append("Warnings:")
            lines += [f"  {w.kind}: {w.message}" for w in self.warnings]
        return "\n".join(lines)
