FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# Deliberately weak: password login with a trivial password.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash labuser && echo 'labuser:labuser' | chpasswd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
