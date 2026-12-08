<div align="center">

<img src="docs/media/banner.png" alt="LatticeZero. Post-quantum security, measured — not imagined." width="100%">

### An open-source lab for post-quantum cryptography, hybrid TLS and quantum-readiness assessment.

[![CI](https://github.com/het-P301204/LatticeZero/actions/workflows/ci.yml/badge.svg)](https://github.com/het-P301204/LatticeZero/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-8b5cf6)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-22d3ee?logo=python&logoColor=white)
![Next.js 16](https://img.shields.io/badge/Next.js-16-0b0b12?logo=nextdotjs&logoColor=white)
![OpenSSL 3.5](https://img.shields.io/badge/OpenSSL-3.5-721412?logo=openssl&logoColor=white)
![NIST FIPS 203 | 204 | 205](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-0b8fa8)

[Quick start](#quick-start) · [Features](#features) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Security model](#security-model) · [API](docs/API.md) · [Threat model](docs/THREAT_MODEL.md)

</div>

---

LatticeZero runs **real** ML-KEM, ML-DSA and SLH-DSA operations, negotiates **real** hybrid TLS 1.3 handshakes, benchmarks algorithms on your own hardware, and tells you how ready a public website is for the post-quantum transition. Every number on screen comes from an operation that actually ran.

<p align="center">
  <img src="docs/media/ml-kem-walkthrough.gif" width="760" alt="Animated walkthrough of ML-KEM: Alice generates a key pair, Bob encapsulates a shared secret, and both sides end with matching secret fingerprints.">
  <br>
  <sub>The ML-KEM walkthrough in <b>real-operation</b> mode. Key sizes, the ciphertext and the secret fingerprints come from the engine. Secrets and private keys are never shown.</sub>
</p>

> [!IMPORTANT]
> **Status: 0.1.0.** A working local tool for learning, engineering and assessment. It has not been independently audited and is **not** FIPS-validated: it uses FIPS-standardised algorithms through OpenSSL and pyca/cryptography. Do not use it to protect production secrets.

## Why LatticeZero

| Principle | What it means in practice |
|---|---|
| **Measured, not imagined** | Timings, sizes, handshakes and scan results come from real operations on your machine. Anything that is an illustration is labelled as one. |
| **No home-made cryptography** | Every primitive comes from OpenSSL 3.5 or pyca/cryptography. Correctness is pinned by 51 known-answer tests from the NIST ACVP vectors. |
| **Honest wording** | ML-KEM is a KEM, not bulk encryption. A hybrid key exchange is not post-quantum authentication. "Standardised" is not "FIPS-validated", and a high score is not "quantum-safe". |
| **Unknown is not fail** | The readiness model reports a separate coverage figure, so a check that could not be observed never counts against a site. |
| **Private by default** | Everything binds to loopback. Private keys and shared secrets are never stored, logged or put in reports. |

## Features

### Cryptographic lab

- **PQC encryption.** Generate ML-KEM-512/768/1024 keys and encrypt a message with ML-KEM → HKDF-SHA-384 → AES-256-GCM. A step-by-step trace times each operation and a byte map shows the package layout. Flip one bit and watch authentication fail, or see ML-KEM's implicit rejection when the ciphertext is modified.
- **File encryption.** Encrypt files up to 25 MiB into self-describing `.lzero` packages, decrypt them, or inspect a package's header without a key ([format spec](docs/FORMATS.md)).
- **Digital signatures.** Sign and verify with ML-DSA-44/65/87, all 12 SLH-DSA parameter sets, RSA-PSS-3072, ECDSA P-256 and Ed25519. Detached `.lzsig` files, a five-step tamper demo, and side-by-side size and timing comparisons.
- **Hybrid TLS lab.** Three local `openssl s_server` endpoints: classical X25519, hybrid `X25519MLKEM768`, and a fully post-quantum endpoint with an ML-DSA-65 certificate chain. Compare the negotiated group, key-share sizes, bytes on the wire and handshake time.
- **Interactive playground.** An animated Alice-and-Bob walkthrough of ML-KEM in nine steps that can switch from illustration to real engine operations, plus modules on classical key exchange, AES-GCM tampering (in your browser via WebCrypto), signatures, hybrid TLS and migration.

### Security assessment

- **Website scanner.** Enter a public HTTPS host. LatticeZero runs at most nine TLS handshakes and one `HEAD` request, then reports the negotiated group, certificate chain, protocol support and security headers. Private, loopback, link-local and metadata addresses are refused, and connections are pinned to the validated IP.
- **Quantum readiness.** A transparent 100-point model across six categories, with evidence, confidence and a separate coverage figure.
- **Migration roadmap.** Six stages, from discovery and inventory to validation and monitoring, filled with recommendations driven by each host's findings, with `openssl` commands to check the result where one applies.
- **Scan history and exports.** JSON, CSV and PDF, plus a versioned `latticezero.assessment/v1` JSON export for other tools.

### Research

- **Algorithm explorer** for 12 algorithm families: parameter sets, sizes, security assumptions, quantum status and migration alternatives, sourced from the standards.
- **Benchmarks.** Warmed-up, repeated measurements of KEM, signature, symmetric and TLS handshake operations with min, max, mean, median, standard deviation and p95. Export as CSV, JSON or PDF.
- **Quantum threat simulator.** An educational Mosca-model (X + Y > Z) explorer with your own assumptions and optional NIST IR 8547 dates. It predicts nothing.

Also included: a dashboard, a getting-started guide, built-in docs, settings, a command menu (<kbd>Ctrl</kbd> <kbd>K</kbd>), and dark and light themes. The UI works on phones, honours `prefers-reduced-motion`, and targets WCAG 2.2 AA.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard-dark.png" alt="Dashboard with readiness totals and an animated lattice hero"><br><sub><b>Dashboard.</b> Assessment totals, score distribution and recent activity.</sub></td>
    <td width="50%"><img src="docs/screenshots/scan-report-dark.png" alt="Scan result showing a hybrid key exchange and a readiness score of 92"><br><sub><b>Scan result.</b> What the server negotiated, with key exchange and authentication assessed separately.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/encryption-dark.png" alt="PQC encryption lab with a byte map of the encrypted package"><br><sub><b>PQC encryption.</b> ML-KEM-768 → HKDF → AES-256-GCM, with every field of the package mapped.</sub></td>
    <td><img src="docs/screenshots/tls-lab-dark.png" alt="Classical and hybrid TLS handshakes compared side by side"><br><sub><b>Hybrid TLS lab.</b> Two real handshakes against the same endpoint, compared byte for byte.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/readiness-dark.png" alt="Readiness breakdown across six categories"><br><sub><b>Readiness breakdown.</b> Awarded, missing and unknown points for each category.</sub></td>
    <td><img src="docs/screenshots/benchmarks-light.png" alt="Benchmark results for ML-KEM in the light theme"><br><sub><b>Benchmarks.</b> Medians, spread and p95 from runs on this machine.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/explorer-light.png" alt="Algorithm explorer listing ML-KEM, ML-DSA and SLH-DSA"><br><sub><b>Algorithm explorer.</b> Standards, parameter sets and quantum status.</sub></td>
    <td><img src="docs/screenshots/playground-dark.png" alt="Interactive ML-KEM playground"><br><sub><b>Playground.</b> Step through ML-KEM at your own pace, with keyboard controls.</sub></td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/mobile-light.png" width="280" alt="Digital signatures page on a phone">
  <br><sub><b>On a phone.</b> Every page reflows down to 320 px.</sub>
</p>

<sub>The scanner screenshots use the built-in demo data (hosts under `.demo.invalid`), which the app labels as sample data, not measurements of real sites.</sub>

## Quick start

**Prerequisites:** Python 3.12, Node.js 24+, and OpenSSL 3.5 or later as a shared library and CLI. On Windows, Git for Windows already ships OpenSSL 3.5 (`C:\Program Files\Git\ucrt64\bin`) and LatticeZero finds it automatically. On Linux, use a distribution with OpenSSL 3.5 (Debian 13, Ubuntu 25.10+, Fedora 42+).

### Option A: one command

```powershell
# Windows (PowerShell)
.\scripts\dev.ps1
```

```bash
# Linux / macOS
./scripts/dev.sh
```

The first run creates `.venv`, installs the pinned Python dependencies and runs `npm ci`. It then starts the TLS lab (127.0.0.1:8441–8443), the API (http://127.0.0.1:8000, OpenAPI docs at `/api/docs`) and the web app. Open **http://localhost:3000** and press <kbd>Ctrl</kbd>+<kbd>C</kbd> to stop everything. Add `-NoLab` / `--no-lab` to skip the TLS lab.

### Option B: Docker Compose

```bash
docker compose up --build
```

Open **http://127.0.0.1:3000**. Only the web UI is published, and only on the loopback interface. The API and TLS lab live on internal networks, and the lab has no internet access.

### Option C: manual

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r apps/api/requirements-dev.txt     # Windows: .venv\Scripts\python
.venv/bin/python services/tls-lab/lab.py                              # terminal 1 (optional)
.venv/bin/python -m uvicorn latticezero.main:app --app-dir apps/api --host 127.0.0.1 --port 8000 --no-proxy-headers   # terminal 2
npm --prefix apps/web ci && npm --prefix apps/web run dev               # terminal 3
```

The database is created and migrated on first start (`var/latticezero.db`).

### A five-minute tour

1. **Cryptographic lab → PQC encryption.** Generate an ML-KEM-768 key pair, encrypt a message, then flip a bit and watch decryption fail.
2. **Cryptographic lab → Hybrid TLS lab.** Click *Compare classical vs hybrid* to see what ML-KEM adds to a real handshake.
3. **Settings → Demo data.** Load a clearly labelled sample assessment, then open *Quantum readiness* and *Migration roadmap* under Security assessment.
4. **Research → Benchmarks.** Measure the KEMs on your own machine.
5. **Security assessment → Website scanner.** Scan a public host you are authorised to assess.

## Architecture

```mermaid
flowchart LR
  B[Browser] -->|same-origin /api/*| W[Next.js 16<br/>apps/web]
  W -->|rewrite| A[FastAPI<br/>apps/api]
  A --> C[crypto engine<br/>provider registry]
  A --> S[scanner<br/>SSRF guard → TLS probe]
  A --> K[benchmarks<br/>bounded job runner]
  A --> R[reports<br/>PDF · JSON · CSV]
  C --> P[pyca/cryptography]
  C --> N[native OpenSSL ≥ 3.5<br/>EVP via ctypes]
  S --> T[libssl via ctypes<br/>memory BIOs]
  T -->|allow-listed| L[TLS lab<br/>openssl s_server ×3]
  T -->|validated public IP| I[(Internet hosts :443)]
  A --> D[(SQLite<br/>non-secret records)]
```

- **Provider registry.** Every algorithm maps to a provider. pyca/cryptography is used where it supports the algorithm (ML-KEM-768/1024, ML-DSA, AES-GCM, HKDF and the classical schemes). OpenSSL 3.5's EVP API, called through `ctypes`, fills the gaps (ML-KEM-512 and all SLH-DSA sets). Cross-provider interoperability is tested.
- **Real TLS.** Python's `ssl` module cannot offer hybrid groups, so the API drives `libssl` directly through memory BIOs. Python owns the socket, which gives exact byte counts, precise timing and IP pinning.
- **Stateless crypto.** Keys go back to the browser and are never stored. The database holds only non-secret records: scans, findings, benchmark results, settings and activity.

Design decisions are in [ARCHITECTURE.md](docs/ARCHITECTURE.md), the HTTP contract in [API.md](docs/API.md), the design system in [DESIGN.md](docs/DESIGN.md), the file formats in [FORMATS.md](docs/FORMATS.md), and the threat model in [THREAT_MODEL.md](docs/THREAT_MODEL.md).

<details>
<summary><b>Tech stack</b></summary>

| Layer | Tools |
|---|---|
| Web | Next.js 16 (App Router), React 19, TypeScript (strict), Tailwind CSS 4, shadcn/ui, Motion, Recharts, Lucide |
| API | Python 3.12, FastAPI, Pydantic 2, SQLAlchemy 2 + Alembic, SQLite, ReportLab |
| Cryptography | OpenSSL 3.5 (EVP and libssl via ctypes), pyca/cryptography 51 |
| Quality | Pytest, Vitest, Playwright, Ruff, ESLint |
| Delivery | Docker Compose, GitHub Actions, gitleaks, OSV-Scanner |

</details>

## Cryptography and standards

| Purpose | Algorithms | Standard | Provider |
|---|---|---|---|
| Key encapsulation | ML-KEM-512, ML-KEM-768 (default), ML-KEM-1024 | FIPS 203 | pyca (768/1024), OpenSSL EVP (512) |
| Signatures (lattice) | ML-DSA-44, ML-DSA-65 (default), ML-DSA-87 | FIPS 204 | pyca, OpenSSL EVP fallback |
| Signatures (hash-based) | SLH-DSA SHA2/SHAKE × 128/192/256 × s/f (12 sets) | FIPS 205 | OpenSSL EVP |
| Classical signatures | RSA-PSS-3072, ECDSA P-256, Ed25519 | FIPS 186-5, RFC 8017, RFC 8032 | pyca |
| Key derivation | HKDF-SHA-384 | RFC 5869, SP 800-56C | pyca |
| Authenticated encryption | AES-256-GCM, ChaCha20-Poly1305 (benchmarks) | SP 800-38D, RFC 8439 | pyca |
| Hybrid TLS key exchange | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | RFC 8446 + draft-ietf-tls-ecdhe-mlkem | OpenSSL libssl |

The **51 known-answer tests** come from the official NIST ACVP vectors: ML-KEM keygen, encapsulation and decapsulation (including implicit rejection), ML-DSA keygen, verification and deterministic signing, and SLH-DSA keygen and verification. The suite also covers round trips for every algorithm and interop with the stock `openssl` CLI. Measured key, ciphertext and signature sizes match the FIPS tables exactly.

## Verify it yourself

Every result can be reproduced with standard tools:

```bash
# Does a server negotiate hybrid post-quantum key exchange? (OpenSSL 3.5+)
openssl s_client -connect example.com:443 -groups X25519MLKEM768 -brief </dev/null
#   → "Negotiated TLS1.3 group: X25519MLKEM768" when supported

# Verify a LatticeZero ML-DSA, SLH-DSA or Ed25519 signature with the OpenSSL CLI
openssl pkeyutl -verify -rawin -pubin -inkey public.pem -in message.txt -sigfile signature.bin
```

The Hybrid TLS lab page lists ready-to-copy `openssl s_client` commands, with the expected output, for each lab endpoint. `.lzsig` files carry the raw signature (base64), the key fingerprint and the SHA-256 of the signed bytes. ECDSA and RSA-PSS commands are in [FORMATS.md](docs/FORMATS.md).

## Readiness scoring

| Category | Points | Checks |
|---|---:|---|
| Post-quantum or hybrid key establishment | 35 | Hybrid ML-KEM group negotiated for a browser-like offer (25) · additional hybrid groups (5) · forward secrecy in every handshake (5) |
| TLS protocol and configuration | 20 | TLS 1.3 supported (12) · TLS 1.1 disabled (4) · TLS 1.0 disabled (4) |
| Authentication and signature readiness | 20 | Trusted chain (5) · hostname match (3) · key strength (4) · SHA-256+ signature (3) · post-quantum leaf key (3) · post-quantum chain signatures (2) |
| Symmetric cryptographic configuration | 10 | 256-bit AEAD negotiated (6) · TLS 1.2 limited to AEAD (4) |
| Certificate management indicators | 10 | ≥ 30 days of validity left (4) · lifetime ≤ 398 days (3) · issuing chain served (3) |
| Supporting HTTPS security controls | 5 | HSTS ≥ 1 year (3) · `includeSubDomains` (1) · `nosniff` plus CSP or X-Frame-Options (1) |

**Bands:** 0–24 Early-stage · 25–49 Developing · 50–74 Transitioning · 75–89 Advanced transition · 90–100 High observed readiness.

Each category shows its method, evidence, awarded, missing and unknown points, confidence and recommendations. An "unknown" check earns no points but is not a failure: it lowers the separate **coverage** figure instead. Findings and recommendations are pure functions of the observations, so the same observations always give the same result. This is an engineering assessment of what can be observed from outside, not a NIST compliance score, and a high score does not mean a service is quantum-safe.

## Benchmark methodology

- Measured in-process with `time.perf_counter_ns`, after warm-up iterations that are excluded from the statistics.
- Each run reports the sample count, min, max, mean, median, standard deviation and p95 per operation, plus throughput in MiB/s for symmetric encryption.
- Sizes are measured from the bytes produced, not copied from tables.
- Every run stores its environment: CPU, OS, Python, OpenSSL and pyca versions, and the provider for each algorithm.
- Benchmarks run one at a time, with iteration and time budgets. The numbers describe *this* machine, so compare runs on the same host and look at orders of magnitude rather than small differences.

Sample medians from the development machine (n = 30): ML-KEM-768 keygen 0.136 ms, encapsulate 0.036 ms, decapsulate 0.054 ms; ML-DSA-65 sign 0.199 ms, verify 0.067 ms; SLH-DSA-SHA2-128s sign ≈ 225 ms.

## Security model

- **Local by default.** Everything binds to 127.0.0.1, and Docker publishes only the web UI on loopback. `LZ_MODE=public` disables secret reveal, history listing and deletion, settings writes and demo data, and lowers the limits.
- **No secret persistence or logging.** Private keys and shared secrets exist only for the duration of a request. They are never written to the database, logs or reports, and uploads are processed in memory. Shared secrets are shown only as domain-separated fingerprints unless you explicitly reveal them in local mode.
- **SSRF-safe scanner.** Strict URL parsing, IDNA, DNS resolution with a timeout, and rejection of every non-global address (including IPv4-mapped, 6to4, NAT64, CGNAT and cloud metadata). Connections go to the validated IP, only port 443 is allowed by default, redirects are not followed, and scans are rate-limited and concurrency-bounded. The scanner cannot reach the TLS lab or other containers.
- **Hardened HTTP.** Request-size limits; per-client rate limits that a forged `X-Forwarded-For` cannot dodge; a Host allow-list against DNS rebinding; refusal of cross-site writes (Fetch Metadata); CSP and security headers; validation errors that never echo input; bounded job queues with timeouts; and parameterised SQL.
- **Reports you can trust.** A signature-verification PDF is built only from a short-lived, server-signed attestation of a verification the API performed, so it cannot be forged by posting `valid: true`.
- **Never weakened.** Certificate verification is never disabled to make a result look better. An invalid chain is reported as such.

Two rounds of security and bug review have been run against the code and their findings fixed (see the [changelog](CHANGELOG.md)). See [SECURITY.md](SECURITY.md) to report a vulnerability and [THREAT_MODEL.md](docs/THREAT_MODEL.md) for assets, trust boundaries and residual risks.

> [!WARNING]
> Only scan systems you are authorised to assess.

## Configuration

All settings are optional environment variables with the `LZ_` prefix. See [.env.example](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `LZ_MODE` | `local` | `local` or `public` (see [Security model](#security-model)) |
| `LZ_DATABASE_URL` | `sqlite:///var/latticezero.db` | SQLAlchemy URL |
| `LZ_OPENSSL_LIBCRYPTO`, `LZ_OPENSSL_LIBSSL`, `LZ_OPENSSL_BIN` | auto-detected | Point at OpenSSL ≥ 3.5 if detection fails |
| `LZ_MAX_FILE_BYTES` / `LZ_MAX_MESSAGE_BYTES` | 25 MiB / 64 KiB | Upload limits |
| `LZ_SCAN_RATE_PER_MINUTE`, `LZ_SCAN_CONCURRENCY` | 6, 2 | Scanner limits |
| `LZ_SCANNER_ALLOWED_PORTS` | `[443]` | Ports the scanner may connect to |
| `LZ_RETENTION_DAYS` | 30 | Automatic deletion of old scans and benchmarks |
| `LZ_TRUSTED_PROXY_CIDRS` | loopback | Peers allowed to set `X-Forwarded-For`; the right-most hop outside these ranges is the client |
| `LZ_ALLOWED_HOSTS` | `localhost`, `127.0.0.1`, `::1`, `api` | Host names the API answers to, checked on `Host` and `X-Forwarded-Host`. Add your public name when deploying |
| `LZ_RATE_LIMIT_PER_MINUTE` | 120 | API calls a minute per client |
| `LZ_TLS_LAB_HOST`, `LZ_TLS_LAB_SNI`, `LZ_TLS_LAB_CA_FILE` | `127.0.0.1`, `lab.latticezero.test`, `var/tls-lab/ca.crt` | TLS lab location |
| `LZ_API_ORIGIN` (web) | `http://127.0.0.1:8000` | Where Next.js proxies `/api/*`, set at build time |
| `LZ_TRUST_FORWARDED_FOR` (web) | unset | Set to `1` only behind a reverse proxy that writes `X-Forwarded-For`; otherwise the web server drops the client's copy |
| `LZ_TLS_LAB_OUT`, `LZ_TLS_LAB_CA_OUT` (lab) | `var/tls-lab`, unset | Where the lab keeps its keys; an optional second directory that receives only `ca.crt` |

## Testing

| Suite | Count | Command |
|---|---:|---|
| API: unit, contract, KAT, interop and TLS lab | 543 | `.venv/bin/python -m pytest -q apps/api/tests` |
| Web: unit and component (Vitest) | 167 | `npm --prefix apps/web test` |
| End to end (Playwright, against a running stack) | 42 | `npm --prefix apps/web run test:e2e` |

```bash
.venv/bin/python -m ruff check apps/api services                      # Python lint
npm --prefix apps/web run typecheck && npm --prefix apps/web run lint  # TypeScript and ESLint
npx --prefix apps/web playwright install chromium                     # once, before the e2e suite
```

Tests that need the internet are marked `network` and are skipped unless `LZ_TEST_NETWORK=1`. The end-to-end suite sends every browser request through one local proxy, so start the API with `LZ_RATE_LIMIT_PER_MINUTE=5000` for it (CI does). CI runs lint, both test suites, a production build, Docker Compose end-to-end tests, gitleaks and OSV-Scanner.

## Limitations

- **Not audited, not FIPS-validated.** LatticeZero relies on OpenSSL and pyca/cryptography for every primitive and adds no cryptography of its own, but its formats and bindings have not been reviewed by a third party.
- **Server-side crypto.** Lab operations run in the local engine, not end-to-end in the browser, and the UI says so. Run the engine on a machine you trust.
- **Single user.** There are no accounts. Public mode is meant for a shared demo, not for multi-tenant use.
- **Scanner scope.** TLS handshake observations and one HTTP `HEAD` request on port 443. No vulnerability scanning, no crawling, and no non-HTTPS services. Results describe the edge that answered, which may be a CDN rather than the origin.
- **File size.** Files are encrypted in memory, up to 25 MiB by default.
- **Metadata in `.lzero`.** The file name, size and SHA-256 hash are authenticated but not encrypted ([FORMATS.md](docs/FORMATS.md)).
- **Docker.** The Compose stack and Dockerfiles are covered by CI but were not run on the development machine.

## Roadmap

- [ ] Streaming encryption for files larger than memory
- [ ] Nonce-based Content Security Policy, removing `'unsafe-inline'` for scripts
- [ ] Shared rate limiting for multi-process public deployments
- [ ] Post-quantum certificate checks against public CAs as ML-DSA certificates become available
- [ ] Independent third-party review of the `.lzero` and `.lzsig` formats

Ideas and pull requests are welcome. Open an issue to discuss larger changes first.

## Project layout

```
apps/api/            FastAPI service (package `latticezero`), Alembic migrations, Pytest suite
apps/web/            Next.js app, Vitest and Playwright tests
services/tls-lab/    Lab PKI generation and openssl s_server supervisor
packages/shared/     latticezero.assessment/v1 JSON Schema
docs/                Architecture, API contract, design system, formats, threat model, media
scripts/             dev.ps1 / dev.sh one-command launchers
```

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).

## References

- NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA)
- NIST [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) (GCM), [SP 800-56C](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final) (key derivation), [IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) (transition to PQC)
- IETF [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) (TLS 1.3), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) (HKDF), [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (hybrid ML-KEM groups)
- M. Mosca, "Cybersecurity in an era with quantum computers: will we be ready?", IEEE Security & Privacy, 2018
- [OpenSSL 3.5](https://openssl-library.org/) · [pyca/cryptography](https://cryptography.io/) · [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) test vectors

<div align="center"><sub>Built for engineers who would rather measure than guess.</sub></div>
