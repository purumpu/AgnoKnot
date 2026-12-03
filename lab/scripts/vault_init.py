"""Initialize the lab Vault on its first start and unseal it; runs on the host.

python3 lab/scripts/vault_init.py http://10.255.0.5:8200 LAB_SECRETS_DIR
The unseal key and the root token are written to LAB_SECRETS_DIR/vault-init.json (mode 600)
and are never printed. Only the standard library is used.
"""

import json
import os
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


def main(addr: str, secrets: str) -> int:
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
        code, init = call(f"{addr}/v1/sys/init", "PUT", {"secret_shares": 1, "secret_threshold": 1})
        if code != 200:
            print(f"init failed: HTTP {code}", file=sys.stderr)
            return 1
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(init, f)
        if "SUDO_UID" in os.environ:
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        print("Vault initialized; keys saved to", path)

    if call(f"{addr}/v1/sys/seal-status")[1]["sealed"]:
        with open(path) as f:
            key = json.load(f)["keys_b64"][0]
        code, result = call(f"{addr}/v1/sys/unseal", "PUT", {"key": key})
        if code != 200 or result.get("sealed"):
            print(f"unseal failed: HTTP {code}", file=sys.stderr)
            return 1
    print("Vault is unsealed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
