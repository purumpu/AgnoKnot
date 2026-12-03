#!/bin/sh
# Credentials come from mounted files, never from the image:
#   /run/secrets/netops_password   password of netops
#   /run/secrets/authorized_keys   public key of netops
set -eu

if [ -s /run/secrets/netops_password ]; then
    printf 'netops:%s\n' "$(cat /run/secrets/netops_password)" | chpasswd
fi
if [ -s /run/secrets/authorized_keys ]; then
    install -d -m 700 -o netops -g netops /home/netops/.ssh
    install -m 600 -o netops -g netops /run/secrets/authorized_keys /home/netops/.ssh/authorized_keys
fi

# The default route of eth0 leads to the management bridge; the data plane gets its routes from FRR.
ip route del default dev eth0 2>/dev/null || true
ip -6 route del default dev eth0 2>/dev/null || true

ssh-keygen -A >/dev/null
/usr/sbin/sshd

exec /usr/lib/frr/docker-start
