FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# Stand-in for a managed employee laptop: user "alice" plus the agents a fleet runs (Wazuh agent + osquery).
# Home is bind-mounted from the VM (lab/laptop/laptop-up.sh seeds it) so the VM's auditd can watch the key file.
ARG OSQUERY_VERSION
ARG OSQUERY_DEB_SHA256
ARG WAZUH_AGENT_APT_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg openssh-client cron tini procps \
 && install -d -m 0755 /etc/apt/keyrings \
 && curl -fsSL --retry 3 https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /etc/apt/keyrings/wazuh.asc \
 && test "$(gpg --show-keys --with-colons /etc/apt/keyrings/wazuh.asc | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')" \
      = 0DCFCA5547B19D2A6099506096B3EE5F29111145 \
 && echo "deb [signed-by=/etc/apt/keyrings/wazuh.asc] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_AGENT_APT_VERSION}" \
 && curl -fsSL --retry 3 -o /tmp/osquery.deb \
      "https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/osquery_${OSQUERY_VERSION}-1.linux_arm64.deb" \
 && echo "${OSQUERY_DEB_SHA256}  /tmp/osquery.deb" | sha256sum -c - \
 && apt-get install -y --no-install-recommends /tmp/osquery.deb \
 && rm -rf /tmp/osquery.deb /var/lib/apt/lists/* \
 && useradd -u 2000 -M -d /home/alice -s /bin/bash alice
COPY gd-mail-open /usr/local/bin/gd-mail-open
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
