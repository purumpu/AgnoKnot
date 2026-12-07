#!/bin/bash
# Create the credentials of the lab outside the repository; run as the ordinary user, not root.
#   lab.env            LAB_INIT_USER, LAB_INIT_PASSWORD: initial account of the IOL and CHR images
#   netops_password    password of the automation user netops (generated)
#   netops_key[.pub]   SSH key of netops (RSA: accepted by IOS, RouterOS and OpenSSH)
#   vault-data/        storage of the Vault server
#   tls/ca.key, ca.crt self-signed CA of the lab; clients of Vault trust only it
#   tls/vault.key, vault.crt  certificate of the Vault server for 10.255.0.5 and 10.255.1.5 (scale topology);
#                      make vault-data gives both to the uid of the Vault container
set -euo pipefail

dir=${1:?usage: secrets.sh DIR}
if [ "$(id -u)" -eq 0 ]; then
    echo "run as your user, not root" >&2
    exit 1
fi

umask 077
mkdir -p "$dir" "$dir/vault-data" "$dir/tls"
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
if [ ! -f "$dir/tls/ca.crt" ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=AgnoKnot lab CA" \
        -keyout "$dir/tls/ca.key" -out "$dir/tls/ca.crt" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi
if [ ! -f "$dir/tls/vault.crt" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$dir/tls/vault.key" 2>/dev/null
    openssl req -new -key "$dir/tls/vault.key" -subj "/CN=vault" \
        | openssl x509 -req -days 825 -CA "$dir/tls/ca.crt" -CAkey "$dir/tls/ca.key" \
            -set_serial "0x$(openssl rand -hex 16)" -out "$dir/tls/vault.crt" \
            -extfile <(printf 'subjectAltName=IP:10.255.0.5,IP:10.255.1.5\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n') \
            2>/dev/null
fi
chmod 700 "$dir/tls"
chmod 600 "$dir"/lab.env "$dir"/netops_password "$dir"/netops_key "$dir"/netops_key.pub
ls -la "$dir"
