ARG BASE
FROM ${BASE}
# python3 runs the executor; iptables for block_ip (host network, NET_ADMIN).
RUN apt-get update && apt-get install -y --no-install-recommends python3 iptables \
 && rm -rf /var/lib/apt/lists/*
COPY executor.py /app/executor.py
CMD ["python3", "/app/executor.py"]
