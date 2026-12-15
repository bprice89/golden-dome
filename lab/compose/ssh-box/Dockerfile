FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# No Wazuh agent inside: the VM's agent tails this box's auth.log from a bind mount (see lab.yml).
# labuser:labuser is deliberately weak: password login with a trivial password.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server rsyslog tini procps \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash labuser && echo 'labuser:labuser' | chpasswd
COPY rsyslog.conf /etc/rsyslog.conf
COPY entrypoint.sh /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
