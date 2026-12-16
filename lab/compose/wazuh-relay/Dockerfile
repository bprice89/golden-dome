FROM alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
# Forwards only agent events (1514) from the laptop's LAN to the Wazuh manager; no enrollment port.
RUN apk add --no-cache socat tini
COPY relay.sh /relay.sh
ENTRYPOINT ["/sbin/tini", "--", "/bin/sh", "/relay.sh"]
