# Agent events (1514) only. No enrollment (1515): gd-laptop's key is pre-issued by laptop-up.
exec socat TCP-LISTEN:1514,fork,reuseaddr TCP:gd-wazuh-manager:1514
