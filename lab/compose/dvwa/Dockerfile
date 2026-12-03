FROM ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115
# Pivot tooling for the DVWA-to-internal attack path.
RUN apt-get update && apt-get install -y --no-install-recommends \
    redis-tools sshpass netcat-openbsd openssh-client \
 && rm -rf /var/lib/apt/lists/*
