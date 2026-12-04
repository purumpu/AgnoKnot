"""Comparison of the current and the intended configuration (Dry-Run and drift)."""

from __future__ import annotations

import difflib
from collections import Counter
from dataclasses import dataclass, field

from agnoknot.drift.normalize import normalize


@dataclass
class Comparison:
    """L_plus: lines on the device missing from the reference; L_minus: reference lines missing on the device."""

    device: str
    L_plus: list[str]
    L_minus: list[str]
    L_ref: int
    diff: list[str] = field(default_factory=list)

    @property
    def delta(self) -> float:
        """Drift degree (6.2): (|L+| + |L-|) / |L_ref|."""
        return (len(self.L_plus) + len(self.L_minus)) / max(self.L_ref, 1)

    @property
    def in_sync(self) -> bool:
        return not self.L_plus and not self.L_minus

    def to_text(self) -> str:
        if self.in_sync:
            return f"{self.device}: in sync"
        head = f"{self.device}: +{len(self.L_plus)} -{len(self.L_minus)} delta={self.delta:.3f}"
        return "\n".join([head, *self.diff])


def compare(current: str, intended: str, platform: str, device: str = "",
            management_interface: str | None = None, key_hash: bool = True) -> Comparison:
    """Compare normalized configurations; the unified diff turns the current one into the intended one."""
    return compare_lines(normalize(current, platform, management_interface, key_hash),
                         normalize(intended, platform, management_interface, key_hash), device)


def compare_lines(actual: list[str], reference: list[str], device: str = "") -> Comparison:
    """L+ and L- as differences of the two multisets of normalized lines."""
    plus = Counter(actual) - Counter(reference)
    minus = Counter(reference) - Counter(actual)
    diff = list(difflib.unified_diff(actual, reference, f"{device} current", f"{device} intended", lineterm=""))
    return Comparison(
        device=device,
        L_plus=sorted(plus.elements()),
        L_minus=sorted(minus.elements()),
        L_ref=len(reference),
        diff=diff,
    )
