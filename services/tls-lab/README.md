# LatticeZero TLS lab

Three real `openssl s_server` endpoints that let you compare classical TLS, hybrid post-quantum key
exchange and post-quantum authentication side by side (decision D5 in `docs/ARCHITECTURE.md`).
Every handshake shown by the LatticeZero UI against these endpoints is a real TLS 1.3 handshake.

| Endpoint | Default port | Server groups | Certificate |
|---|---|---|---|
| `classical` | 8441 | `X25519` | ECDSA P-256, issued by the lab ECDSA P-256 CA |
| `hybrid` | 8442 | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519` (classical fallback) | ECDSA P-256, issued by the lab ECDSA P-256 CA |
| `pq-auth` | 8443 | `X25519MLKEM768` only (no classical fallback) | ML-DSA-65, issued by the lab ML-DSA-65 CA |

All endpoints are TLS 1.3 only. Hybrid key exchange protects the session keys; it does **not** make
authentication post-quantum. Only `pq-auth` authenticates with ML-DSA-65, and its whole chain (leaf
key and issuer signature) is ML-DSA-65.

## Lab PKI

`lab.py` generates the PKI at runtime with the `openssl` CLI (OpenSSL ≥ 3.5) into the output directory
(default `var/tls-lab/`, which is git-ignored — never commit it):

- `ca-ecdsa.{crt,key}`: ECDSA P-256 root. `ca-mldsa65.{crt,key}`: ML-DSA-65 root.
- `ecdsa.{crt,key}`: ECDSA P-256 leaf. `mldsa65.{crt,key}`: ML-DSA-65 leaf. Leaves are valid for
  90 days, with SAN `DNS:<sni>, DNS:localhost, IP:127.0.0.1, IP:::1`.
- `ca.crt`: both roots concatenated. This is the only file the API needs (`LZ_TLS_LAB_CA_FILE`,
  default `var/tls-lab/ca.crt`).

The PKI is reused across restarts and regenerated when files are missing, the SNI changes, a leaf
expires within 7 days, or `--regen` is passed. These are lab-only keys; private keys are written
with mode 0600 on POSIX.

## Run locally

```bash
python services/tls-lab/lab.py                    # 127.0.0.1:8441-8443, SNI lab.latticezero.test
python services/tls-lab/lab.py --ports classical=18441,hybrid=18442,pq-auth=18443 --out /tmp/lab
python services/tls-lab/lab.py --certs-only       # only (re)generate the PKI
```

Options (with their environment-variable equivalents): `--out` (`LZ_TLS_LAB_OUT`), `--bind`
(`LZ_TLS_LAB_BIND`, use `0.0.0.0` inside a container), `--ports` (`LZ_TLS_LAB_PORTS`, either
`id=port,...` or JSON), `--sni` (`LZ_TLS_LAB_SNI`), `--openssl` (`LZ_OPENSSL_BIN`), `--regen`,
`--stop-on-stdin-eof`.

The supervisor prints `READY {...}` once all three ports accept connections. It restarts a crashed
endpoint with exponential backoff (1 s up to 30 s) and refuses to start if a port is already in use.
It stops its children cleanly on Ctrl+C or SIGTERM (and SIGBREAK on Windows). Server errors go to
`<out>/logs/<id>.log`. It uses only the standard library, and every subprocess is started from an
argument list, never a shell.

On Windows the lab finds Git for Windows' OpenSSL 3.5 at
`C:\Program Files\Git\ucrt64\bin\openssl.exe` automatically.

## Docker

```bash
docker build -f services/tls-lab/Dockerfile .     # build context = repository root
```

The image is `python:3.12-slim-trixie` plus Debian 13's `openssl` package (OpenSSL 3.5.x). The build
fails if OpenSSL is older than 3.5. The container runs as uid 10001 and writes the PKI to the
`/lab-pki` volume, where `ca.crt` is 0644 so the API container can read it. `docker-compose.yml`
sets `LZ_TLS_LAB_OUT=/lab-pki` and `LZ_TLS_LAB_BIND=0.0.0.0`, and keeps the lab on an internal
network that only the API can reach.

## Verify independently

Use any OpenSSL ≥ 3.5 `s_client`. In Git Bash, prefix commands with `MSYS_NO_PATHCONV=1`. Replace
`var/tls-lab/ca.crt` with your `--out` directory if you changed it.

```bash
# 1. Hybrid endpoint negotiates the hybrid group
openssl s_client -connect 127.0.0.1:8442 -servername lab.latticezero.test \
  -CAfile var/tls-lab/ca.crt -groups X25519MLKEM768 -brief </dev/null
```

Expected lines:

```
Protocol version: TLSv1.3
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
```

```bash
# 2. Same endpoint, classical client → classical fallback
openssl s_client -connect 127.0.0.1:8442 -servername lab.latticezero.test \
  -CAfile var/tls-lab/ca.crt -groups X25519 -brief </dev/null
```

Expected: `Peer Temp Key: X25519, 253 bits`, and no `Negotiated TLS1.3 group` line. OpenSSL prints
that line only for groups without a classical temp-key type.

```bash
# 3. Classical endpoint ignores the hybrid offer
openssl s_client -connect 127.0.0.1:8441 -servername lab.latticezero.test \
  -CAfile var/tls-lab/ca.crt -groups X25519MLKEM768:X25519 -brief </dev/null
```

Expected: `Peer Temp Key: X25519, 253 bits`.

```bash
# 4. pq-auth refuses a classical-only client (no fallback)
openssl s_client -connect 127.0.0.1:8443 -servername lab.latticezero.test \
  -CAfile var/tls-lab/ca.crt -groups X25519 -brief </dev/null
```

Expected: `... ssl/tls alert handshake failure ... SSL alert number 40`.

```bash
# 5. pq-auth: hybrid key exchange + ML-DSA-65 authentication
openssl s_client -connect 127.0.0.1:8443 -servername lab.latticezero.test \
  -CAfile var/tls-lab/ca.crt -groups X25519MLKEM768 -brief </dev/null
openssl x509 -in var/tls-lab/mldsa65.crt -noout -text | grep -E "Public Key Algorithm|Signature Algorithm"
```

Expected: `Signature type: mldsa65`, `Verification: OK`, `Negotiated TLS1.3 group: X25519MLKEM768`,
and `ML-DSA-65` for both the public-key and signature algorithms.

LatticeZero reads the negotiated group from OpenSSL (`SSL_get0_group_name`) and never infers it from
the cipher suite. The `GET /api/v1/tls/lab/verification` endpoint returns these commands with your
configured host, ports and CA path.
