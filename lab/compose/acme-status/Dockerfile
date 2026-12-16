FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# Acme's internal status page. Vulnerable by design: the host check passes input to a shell.
# curl stays in the image: from a shell here, it is how the API is reached with the pod's token.
RUN apt-get update && apt-get install -y --no-install-recommends python3 iputils-ping curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 10001 app
COPY app.py /opt/acme/app.py
USER app
WORKDIR /home/app
EXPOSE 8080
CMD ["python3", "/opt/acme/app.py"]
