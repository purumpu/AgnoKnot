"""Initialize the lab Vault on its first start and unseal it; runs on the host.

python3 lab/scripts/vault_init.py http://10.255.0.5:8200 LAB_SECRETS_DIR [OWNER]
The unseal key and the root token are written to LAB_SECRETS_DIR/vault-init.json (mode 600)
and are never printed. On later runs the saved file is used to unseal. Only the standard library is used.
"""

import json
import os
import pwd
import shutil
import sys
import time
import urllib.error
import urllib.request


def call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def save_init(path: str, init: dict, owner: str | None) -> None:
    """Write the init response readable only by the lab owner."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(init, f)
    if owner:
        shutil.chown(path, owner, pwd.getpwnam(owner).pw_gid)
    os.chmod(path, 0o600)


def main(addr: str, secrets: str, owner: str | None = None) -> int:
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
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
