"""Initialize the lab Vault on its first start, unseal it and set up access; runs on the host.

python3 lab/scripts/vault_init.py https://10.255.0.5:8200 LAB_SECRETS_DIR [OWNER]
Only https: the certificate of Vault is verified by the lab CA LAB_SECRETS_DIR/tls/ca.crt.
The unseal key and the root token are written to LAB_SECRETS_DIR/vault-init.json (mode 600)
and are never printed. On later runs the saved file is used to unseal. The root token is used
only here: it enables kv v2 and AppRole, writes the policies of lab/vault/policies and one AppRole
per role; role_id and secret_id go to LAB_SECRETS_DIR/approle/<role>/ (mode 600). It also enables the
file audit device: every request and response goes to audit.log in the Vault storage (vault-data, outside
the repository), with tokens and secrets as HMAC. Every step is idempotent. Only the standard library is used.
"""

import json
import os
import pwd
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

POLICIES = Path(__file__).resolve().parent.parent / "vault" / "policies"
ROLES = ("engineer", "scheduler", "auditor")
TOKEN_TTL = "15m"  # token_ttl and token_max_ttl of every AppRole
CA = "tls/ca.crt"  # in LAB_SECRETS_DIR
AUDIT_LOG = "/vault/file/audit.log"  # vault-data inside the Vault container
context: ssl.SSLContext | None = None


def call(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} | ({"X-Vault-Token": token} if token else {})
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5, context=context) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def write_private(path: str, text: str, owner: str | None, exclusive: bool = False) -> None:
    """Write a file readable only by the lab owner."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    if owner:
        shutil.chown(path, owner, pwd.getpwnam(owner).pw_gid)
    os.chmod(path, 0o600)


def save_init(path: str, init: dict, owner: str | None) -> None:
    write_private(path, json.dumps(init), owner, exclusive=True)


def role_body(role: str) -> dict:
    return {"token_policies": [f"agnoknot-{role}"], "token_ttl": TOKEN_TTL, "token_max_ttl": TOKEN_TTL,
            "secret_id_ttl": "0", "token_type": "service"}


def configure(addr: str, token: str, secrets: str, owner: str | None) -> list[str]:
    """Enable the audit log, kv v2 and AppRole, write policies and roles, save role_id and secret_id; return errors."""
    errors = []

    def put(path: str, body: dict, ok=(200, 204)) -> dict:
        code, result = call(f"{addr}/v1/{path}", "POST", body, token)
        if code not in ok:
            errors.append(f"{path}: HTTP {code}")
        return result

    audit = call(f"{addr}/v1/sys/audit", token=token)[1]
    if "file/" not in audit.get("data", audit):
        put("sys/audit/file", {"type": "file", "options": {"file_path": AUDIT_LOG}})
    if "secret/" not in call(f"{addr}/v1/sys/mounts", token=token)[1].get("data", {}):
        put("sys/mounts/secret", {"type": "kv", "options": {"version": "2"}})
    if "approle/" not in call(f"{addr}/v1/sys/auth", token=token)[1].get("data", {}):
        put("sys/auth/approle", {"type": "approle"})
    for policy in sorted(POLICIES.glob("*.hcl")):
        put(f"sys/policies/acl/{policy.stem}", {"policy": policy.read_text()})

    base = Path(secrets) / "approle"
    for role in ROLES:
        put(f"auth/approle/role/{role}", role_body(role))
        folder = base / role
        folder.mkdir(parents=True, exist_ok=True)
        for path in (base, folder):
            os.chmod(path, 0o700)
            if owner:
                shutil.chown(path, owner, pwd.getpwnam(owner).pw_gid)
        code, result = call(f"{addr}/v1/auth/approle/role/{role}/role-id", token=token)
        if code != 200:
            errors.append(f"role-id of {role}: HTTP {code}")
            continue
        write_private(str(folder / "role_id"), result["data"]["role_id"], owner)

        secret_file = folder / "secret_id"
        if secret_file.exists():
            code, _ = call(f"{addr}/v1/auth/approle/role/{role}/secret-id/lookup", "POST",
                           {"secret_id": secret_file.read_text().strip()}, token)
            if code == 200:
                continue
        result = put(f"auth/approle/role/{role}/secret-id", {})
        if "data" in result:
            write_private(str(secret_file), result["data"]["secret_id"], owner)
    return errors


def main(addr: str, secrets: str, owner: str | None = None) -> int:
    global context
    if not addr.startswith("https://"):
        print(f"Vault must be reached over https, not {addr}", file=sys.stderr)
        return 1
    try:
        context = ssl.create_default_context(cafile=os.path.join(secrets, CA))
    except OSError:
        print(f"lab CA {os.path.join(secrets, CA)} is missing: run 'make lab-secrets'", file=sys.stderr)
        return 1
    for _ in range(60):
        try:
            status = call(f"{addr}/v1/sys/seal-status")[1]
            break
        except OSError:
            time.sleep(2)
    else:
        print(f"Vault at {addr} does not answer", file=sys.stderr)
        return 1

    path = os.path.join(secrets, "vault-init.json")
    if not status["initialized"]:
        if os.path.exists(path):
            print(f"Vault is not initialized but {path} exists; it belongs to other Vault data, "
                  "move it away to initialize again", file=sys.stderr)
            return 1
        code, init = call(f"{addr}/v1/sys/init", "PUT", {"secret_shares": 1, "secret_threshold": 1})
        if code != 200:
            print(f"init failed: HTTP {code}", file=sys.stderr)
            return 1
        save_init(path, init, owner)
        print("Vault initialized; keys saved to", path)
    elif not os.path.exists(path):
        print(f"Vault is initialized but {path} is missing", file=sys.stderr)
        return 1

    if call(f"{addr}/v1/sys/seal-status")[1]["sealed"]:
        with open(path) as f:
            key = json.load(f)["keys_base64"][0]
        code, result = call(f"{addr}/v1/sys/unseal", "PUT", {"key": key})
        if code != 200 or result.get("sealed"):
            print(f"unseal failed: HTTP {code}", file=sys.stderr)
            return 1
    print("Vault is unsealed")

    for _ in range(30):  # an unsealed node becomes active after a short while
        if call(f"{addr}/v1/sys/health")[0] == 200:
            break
        time.sleep(1)
    with open(path) as f:
        root_token = json.load(f)["root_token"]
    errors = configure(addr, root_token, secrets, owner)
    if errors:
        print("access setup failed: " + "; ".join(errors), file=sys.stderr)
        return 1
    print(f"AppRole roles {', '.join(ROLES)} ready; role_id and secret_id in {secrets}/approle")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
