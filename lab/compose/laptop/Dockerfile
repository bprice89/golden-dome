FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# Stand-in for a managed employee laptop: a Linux user "alice" plus the endpoint sensor a fleet runs (osquery).
# Home is bind-mounted from the VM (lab/laptop/laptop-up.sh seeds it) so the VM's auditd can watch the key files.
ARG OSQUERY_VERSION
ARG OSQUERY_DEB_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl openssh-client cron tini procps \
 && curl -fsSL --retry 3 -o /tmp/osquery.deb \
      "https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/osquery_${OSQUERY_VERSION}-1.linux_arm64.deb" \
 && echo "${OSQUERY_DEB_SHA256}  /tmp/osquery.deb" | sha256sum -c - \
 && apt-get install -y --no-install-recommends /tmp/osquery.deb \
 && rm -rf /tmp/osquery.deb /var/lib/apt/lists/* \
 && useradd -u 2000 -M -d /home/alice -s /bin/bash alice
COPY gd-mail-open /usr/local/bin/gd-mail-open
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
