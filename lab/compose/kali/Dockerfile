FROM kalilinux/kali-rolling@sha256:84f3e2652478d27ec240743a5935be6948c409e099207f407517f7891ab56321
# Attacker toolbox, installed at build time (no egress at runtime).
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl netcat-openbsd sqlmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
