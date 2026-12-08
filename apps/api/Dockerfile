# syntax=docker/dockerfile:1
# LatticeZero API — Python 3.12 on Debian 13 "trixie" (system OpenSSL 3.5.x, required for
# ML-KEM-512 / SLH-DSA via EVP and hybrid TLS groups via libssl).
# Build from the repository root:  docker build -f apps/api/Dockerfile -t latticezero-api .

FROM python:3.12-slim-trixie AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && python - <<'EOF'
import ctypes, sys
lc = ctypes.CDLL("libcrypto.so.3"); lc.OpenSSL_version_num.restype = ctypes.c_ulong
v = lc.OpenSSL_version_num()
print(f"system OpenSSL 0x{v:x}")
sys.exit(0 if v >= 0x30500000 else "OpenSSL >= 3.5 required")
EOF

WORKDIR /app
COPY apps/api/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

COPY apps/api/latticezero ./latticezero
COPY apps/api/alembic ./alembic
COPY apps/api/alembic.ini ./alembic.ini

RUN useradd --system --uid 10001 --home /app latticezero \
 && mkdir -p /data && chown latticezero /data
USER 10001

ENV LZ_DATABASE_URL=sqlite:////data/latticezero.db LZ_VAR_DIR=/data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"
# --no-proxy-headers: client addresses come only from latticezero.security, never from headers.
CMD ["uvicorn", "latticezero.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-proxy-headers"]
