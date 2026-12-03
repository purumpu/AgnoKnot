# FRR with an SSH server and an automation user; credentials are supplied at run time.
FROM quay.io/frrouting/frr:10.4.1

RUN apk add --no-cache openssh-server sudo python3 \
 && adduser -D -s /bin/sh netops \
 && addgroup netops frr \
 && addgroup netops frrvty \
 && echo 'netops:*' | chpasswd -e \
 && rm -f /etc/ssh/ssh_host_*

COPY daemons frr.conf /etc/frr/
COPY sshd_config /etc/ssh/sshd_config
COPY sudoers /etc/sudoers.d/netops
COPY start.sh /usr/local/sbin/start.sh

RUN chown frr:frr /etc/frr/frr.conf /etc/frr/daemons \
 && chmod 660 /etc/frr/frr.conf \
 && chmod 440 /etc/sudoers.d/netops \
 && chmod 755 /usr/local/sbin/start.sh

CMD ["/usr/local/sbin/start.sh"]
