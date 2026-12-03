#!/bin/bash
# Create the credentials of the lab outside the repository; run as the ordinary user, not root.
#   lab.env            LAB_INIT_USER, LAB_INIT_PASSWORD: initial account of the IOL and CHR images
#   netops_password    password of the automation user netops (generated)
#   netops_key[.pub]   SSH key of netops (RSA: accepted by IOS, RouterOS and OpenSSH)
#   vault-data/        storage of the Vault server
set -euo pipefail

dir=${1:?usage: secrets.sh DIR}
if [ "$(id -u)" -eq 0 ]; then
    echo "run as your user, not root" >&2
    exit 1
fi

umask 077
mkdir -p "$dir" "$dir/vault-data"
chmod 700 "$dir"

if [ ! -f "$dir/lab.env" ]; then
    read -r -p "Initial user of IOL and CHR images: " user
    read -r -s -p "Initial password: " password
    echo
    printf 'LAB_INIT_USER=%q\nLAB_INIT_PASSWORD=%q\n' "$user" "$password" > "$dir/lab.env"
fi
if [ ! -f "$dir/netops_password" ]; then
    python3 -c 'import secrets, string; a = string.ascii_letters + string.digits
print("".join(secrets.choice(a) for _ in range(24)), end="")' > "$dir/netops_password"
fi
if [ ! -f "$dir/netops_key" ]; then
    ssh-keygen -q -t rsa -b 3072 -N '' -C netops -f "$dir/netops_key"
fi
chmod 600 "$dir"/lab.env "$dir"/netops_password "$dir"/netops_key "$dir"/netops_key.pub
ls -la "$dir"
