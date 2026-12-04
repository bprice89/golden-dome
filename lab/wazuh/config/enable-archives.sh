#!/usr/bin/with-contenv bash
# The image ships filebeat with archives off and resets it each start; flip it on every boot.
sed -i '/^    archives:/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
grep -A1 '^    archives:' /etc/filebeat/filebeat.yml | grep -q 'enabled: true'
