"""Roles of the actors and the operations each may run; the role comes from the Vault token policy."""

from __future__ import annotations

ALLOWED = {
    "engineer": {"dry-run", "deploy", "drift", "rollback", "report"},
    "scheduler": {"drift", "report"},
    "auditor": {"journal", "report"},
}


def allowed(role: str, operation: str) -> bool:
    return operation in ALLOWED.get(role, set())
