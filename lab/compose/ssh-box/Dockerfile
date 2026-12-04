FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG WAZUH_AGENT_APT_VERSION
# Wazuh apt key must match the published fingerprint, else the build fails.
# labuser:labuser is deliberately weak: password login with a trivial password.
RUN test -n "$WAZUH_AGENT_APT_VERSION" \
 && apt-get update && apt-get install -y --no-install-recommends \
      openssh-server rsyslog tini ca-certificates curl gnupg procps \
 && install -d -m 0755 /etc/apt/keyrings \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh.asc \
 && gpg --show-keys --with-colons /tmp/wazuh.asc | awk -F: '/^fpr/{print $10; exit}' \
      | grep -qx 0DCFCA5547B19D2A6099506096B3EE5F29111145 \
 && gpg --dearmor < /tmp/wazuh.asc > /etc/apt/keyrings/wazuh.gpg && rm /tmp/wazuh.asc \
 && echo "deb [signed-by=/etc/apt/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_AGENT_APT_VERSION}" \
 && apt-get purge -y curl gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash labuser && echo 'labuser:labuser' | chpasswd
COPY rsyslog.conf /etc/rsyslog.conf
COPY entrypoint.sh /entrypoint.sh
ENV WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=gd-ssh
EXPOSE 22
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
