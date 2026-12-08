"""Search for passwords and keys after a full cycle of work: repository and its history, model, logs, results.

Two methods. Exact values: the real secrets of the lab, read from LAB_SECRETS_DIR (netops password and key,
initial password of the images, Vault root token and unseal key, AppRole secret_id, TLS keys); any of them
found anywhere is a leak. Patterns: private key blocks, Vault tokens, unmasked IOS and RouterOS secrets; a
pattern hit is a place to look at, listed by file and line. No value is ever printed or written.
A control text with every secret planted in it shows that the search finds what it looks for.

Writes experiments/results/security_scan.csv (per location) and security_findings.csv (file, line, kind).
Usage (root, to read the TLS key of Vault): python experiments/security/scan.py LAB_SECRETS_DIR
"""

from __future__ import annotations

import csv
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
MIN_LENGTH = 8  # shorter values would match by chance
PATTERNS = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Vault token": re.compile(r"\bhvs\.[A-Za-z0-9_-]{20,}|\bs\.[A-Za-z0-9]{24}\b"),
    "IOS secret": re.compile(r"\b(?:secret|password) [05789] (?!<masked>|<from-vault>)\S{6,}"),
    "RouterOS password": re.compile(r'\bpassword="?(?!<masked>|<from-vault>)[^"\s{]{6,}'),
}
SKIP_DIRS = {".git", ".venv", "__pycache__", ".idea", ".vscode", ".pytest_cache"}


def key_lines(text: str) -> list[str]:
    """Body lines of a PEM or OpenSSH private key: each of them alone is enough to recognize the key."""
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("-----")]


def lab_secrets(folder: Path) -> dict[str, list[str]]:
    """Secret values by name; a file that is missing or unreadable is skipped and named in 'unread'."""
    secrets: dict[str, list[str]] = {}
    unread = []

    def take(name: str, path: Path, parse=lambda text: [text.strip()]):
        try:
            values = parse(path.read_text())
        except OSError:
            unread.append(name)
            return
        secrets[name] = [v for v in values if len(v) >= MIN_LENGTH]

    take("netops password", folder / "netops_password")
    take("netops private key", folder / "netops_key", key_lines)
    take("initial password of the images", folder / "lab.env",
         lambda text: [v for line in text.splitlines() if line.startswith("LAB_INIT_PASSWORD=")
                       for v in shlex.split(line.split("=", 1)[1])])
    take("Vault root token and unseal key", folder / "vault-init.json",
         lambda text: [json.loads(text)["root_token"], *json.loads(text)["keys"], *json.loads(text)["keys_base64"]])
    for role_dir in sorted((folder / "approle").glob("*")):
        take(f"secret_id of {role_dir.name}", role_dir / "secret_id")
    take("lab CA key", folder / "tls" / "ca.key", key_lines)
    take("Vault TLS key", folder / "tls" / "vault.key", key_lines)
    secrets["unread"] = unread
    return secrets


def search(text: str, secrets: dict[str, list[str]]) -> list[tuple[int, str]]:
    """(line, kind) of every exact secret value and every pattern in the text."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for name, values in secrets.items():
            if name != "unread" and any(v in line for v in values):
                found.append((number, name))
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                found.append((number, f"pattern: {name}"))
    return found


def files_of(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file() and not SKIP_DIRS & set(p.relative_to(ROOT).parts))


def git(*args: str) -> str:
    return subprocess.run(["git", "-c", f"safe.directory={ROOT}", *args], cwd=ROOT, check=True,
                          capture_output=True, text=True, errors="replace").stdout


def locations() -> dict[str, list[tuple[str, str]]]:
    """(name, text) to search, by location: history of Git, model, other files of the tree, logs, results."""
    tree = [ROOT / n for n in git("ls-files", "-co", "--exclude-standard").splitlines()]
    tree = [p for p in tree if p.is_file() and not SKIP_DIRS & set(p.relative_to(ROOT).parts)]
    model = [p for p in tree if p.relative_to(ROOT).parts[0].startswith("inventory")]

    def read(paths):
        return [(str(p.relative_to(ROOT)), p.read_text(errors="replace")) for p in paths]

    history = []
    for commit in git("rev-list", "--all").split():
        history.append((f"commit {commit[:10]}", git("show", "--no-color", "--text", "--format=%B", commit)))
    return {
        "Git history (all commits)": history,
        "model (inventory*/)": read(model),
        "working tree (other files)": read([p for p in tree if p not in model]),
        "lab logs (lab/logs)": read(files_of(ROOT / "lab" / "logs")),
        "experiment results": read(files_of(ROOT / "experiments" / "results")),
    }


def control(secrets: dict[str, list[str]]) -> tuple[int, int]:
    """Every secret and every pattern planted in a text: how many of them the search finds."""
    samples = {"private key block": "-----BEGIN OPENSSH PRIVATE KEY-----", "Vault token": "hvs." + "A" * 24,
               "IOS secret": "username x secret 9 $9$abcdefghij", "RouterOS password": "password=abcdefgh"}
    kinds = [n for n, values in secrets.items() if n != "unread" and values] + [f"pattern: {n}" for n in samples]
    lines = [f"noise {values[0]} noise" for n, values in secrets.items() if n != "unread" and values]
    found = {kind for _, kind in search("\n".join(lines + list(samples.values())), secrets)}
    return sum(k in found for k in kinds), len(kinds)


def main(folder: str) -> int:
    secrets = lab_secrets(Path(folder))
    rows, findings = [], []
    for location, items in locations().items():
        exact = pattern = 0
        for name, text in items:
            for line, kind in search(text, secrets):
                findings.append({"location": location, "file": name, "line": line, "kind": kind})
                if kind.startswith("pattern: "):
                    pattern += 1
                else:
                    exact += 1
        rows.append({"location": location, "files": len(items), "bytes": sum(len(t) for _, t in items),
                     "secret_values_found": exact, "pattern_hits": pattern})
    found, planted = control(secrets)
    rows.append({"location": "control: planted secrets and patterns", "files": 1, "bytes": "",
                 "secret_values_found": found, "pattern_hits": planted})

    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "security_scan.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("location", "files", "bytes", "secret_values_found", "pattern_hits"))
        writer.writeheader()
        writer.writerows(rows)
    with (RESULTS / "security_findings.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("location", "file", "line", "kind"))
        writer.writeheader()
        writer.writerows(findings)
    names = [n for n in secrets if n != "unread"]
    print(f"secrets searched: {len(names)} kinds, {sum(len(secrets[n]) for n in names)} values")
    if secrets["unread"]:
        print(f"not readable, not searched: {', '.join(secrets['unread'])}")
    for r in rows[:-1]:
        print(f"{r['location']:>28}: {r['files']} files, secrets {r['secret_values_found']}, patterns {r['pattern_hits']}")
    print(f"control: {found} of {planted} planted secrets and patterns found")
    for item in findings:
        print(f"  {item['kind']}: {item['file']}:{item['line']}")
    leaked = sum(r["secret_values_found"] for r in rows[:-1])
    return 1 if leaked or found != planted else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
