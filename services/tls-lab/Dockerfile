# LatticeZero TLS lab — three `openssl s_server` endpoints (classical / hybrid / pq-auth), see lab.py.
# Build from the repository root:  docker build -f services/tls-lab/Dockerfile .
#
# Debian 13 "trixie" ships OpenSSL 3.5.x (3.5.1 at release, plus security updates), which provides the
# hybrid TLS groups X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 and ML-DSA keys.
# The build fails if the installed OpenSSL is older than 3.5.
FROM python:3.12-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version \
 && python -c "import subprocess, sys; v = subprocess.check_output(['openssl', 'version'], text=True).split()[1]; \
major, minor = (int(x) for x in v.split('.')[:2]); \
sys.exit(0 if (major, minor) >= (3, 5) else f'OpenSSL >= 3.5 required, found {v}')"

# Non-root runtime user, with a uid different from the API's (10001) so the API cannot read lab keys.
# /lab-pki holds the keys and stays private to this container (0700); /lab-ca receives only the CA
# bundle and is the one volume shared with the API. Both are created here so the named volumes
# mounted over them inherit this ownership.
RUN useradd --uid 10002 --user-group --no-create-home --shell /usr/sbin/nologin lab \
 && mkdir -p /lab-pki /lab-ca \
 && chown 10002:10002 /lab-pki /lab-ca \
 && chmod 0700 /lab-pki \
 && chmod 0755 /lab-ca

WORKDIR /app
# Only the script: lab keys/certificates are generated at runtime into the volume, never baked in.
COPY services/tls-lab/lab.py /app/lab.py

ENV PYTHONUNBUFFERED=1 \
    LZ_TLS_LAB_OUT=/lab-pki \
    LZ_TLS_LAB_CA_OUT=/lab-ca
USER 10002
EXPOSE 8441 8442 8443

# Foreground supervisor; SIGTERM/SIGINT stop the s_server children cleanly.
CMD ["python", "lab.py"]
