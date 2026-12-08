# LatticeZero — Architecture & Status

Single source of truth for architecture decisions and development status. Keep it compact.

## 1. Verified environment (2026-12-08, dev machine: Windows 11)

| Component | Version | Notes |
|---|---|---|
| Python | 3.12.10 | `ssl` module links OpenSSL **3.0.16** → cannot negotiate hybrid TLS groups. Not used for PQC/TLS probing. |
| pyca/cryptography | 51.0.1 (bundles OpenSSL 4.1.1) | Exposes **ML-KEM-768/1024, ML-DSA-44/65/87**, AES-GCM, HKDF, ChaCha20-Poly1305, RSA, ECDSA, Ed25519, X25519. **No ML-KEM-512, no SLH-DSA, no TLS.** |
| OpenSSL (native) | 3.5.9 | Windows: `C:\Program Files\Git\ucrt64\bin\libcrypto-3-x64.dll`, `libssl-3-x64.dll`, `openssl.exe`. Linux/Docker: Debian trixie `libssl3` 3.5.x. Provides ML-KEM-512/768/1024, ML-DSA, all 12 SLH-DSA sets, TLS groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. |
| Node.js | 26.14.0 (OpenSSL 3.5.9) | Frontend only. |
| Docker | **not installed** on dev machine | Compose files are provided but not executed locally. |

Spikes run before design (both passed):
- ctypes → `EVP_PKEY_encapsulate/decapsulate` (ML-KEM-512), `EVP_PKEY_sign_message_init` (SLH-DSA-SHA2-128f, ML-DSA-65), tamper rejection.
- ctypes → libssl with **memory BIOs** (Python owns the socket): negotiated `X25519MLKEM768` against a local `openssl s_server` and against public sites; exact handshake byte counts; `SSL_get0_group_name`; chain verification; ML-DSA-65 certificate authentication.

## 2. Architecture

```
Browser ──► Next.js (apps/web, :3000) ──rewrite /api/*──► FastAPI (apps/api, :8000)
                                                            │
                         ┌──────────────────────────────────┼─────────────────────────┐
                         ▼                                  ▼                         ▼
              latticezero.crypto                latticezero.scanner           latticezero.bench
   (provider registry: pyca | openssl-evp)   (SSRF guard → native TLS probe)  (bounded job runner)
                         │                                  │                         │
                         └────────► latticezero.native (ctypes → OpenSSL ≥ 3.5) ◄─────┘
                                                            │
                                  TLS lab (services/tls-lab): openssl s_server ×3 on 127.0.0.1 / docker network
SQLite (SQLAlchemy 2 + Alembic) ← non-sensitive records only (scans, findings, benchmarks, settings, activity)
```

### Key decisions

| # | Decision | Why |
|---|---|---|
| D1 | **Provider registry**: each algorithm maps to a preferred provider. pyca/cryptography where it supports the algorithm (maintained bindings); OpenSSL 3.5 EVP via ctypes (`latticezero.native.evp`) for ML-KEM-512 and SLH-DSA. Capabilities endpoint reports provider + version per algorithm. | Prompt prefers maintained bindings; EVP fills verified gaps. Cross-provider interop is tested. |
| D2 | **TLS probing via ctypes libssl + memory BIOs** (`latticezero.native.tls`). Python owns the socket (timeouts, byte counting, IP pinning). | Python `ssl` is OpenSSL 3.0 on Windows; CLI parsing can't time handshakes precisely. |
| D3 | **Server-side crypto in a local engine**, clearly disclosed in the UI ("runs in the LatticeZero engine on this machine"). No E2E / zero-knowledge claims. Stateless: keys are returned to the browser and never stored. | One verified implementation; browser PQC libraries not needed. |
| D4 | **KEM-DEM package format `.lzero`** (see `docs/FORMATS.md`): ML-KEM → HKDF-SHA-384 (random 32-byte salt, domain-separated info) → AES-256-GCM, full header as AAD. Fresh encapsulation per package ⇒ single-use key ⇒ no nonce reuse. Bounded size (default 25 MiB), no custom streaming. | Prompt: reviewed construction, bounded files first. |
| D5 | **TLS lab**: 3 `openssl s_server` endpoints, runtime-generated lab CA (never committed): `classical` (X25519, ECDSA P-256 cert), `hybrid` (X25519MLKEM768 + SecP256r1MLKEM768 + X25519 fallback, ECDSA P-256 cert), `pq-auth` (X25519MLKEM768 only, **ML-DSA-65 cert**). Lab targets are a fixed allow-list reached by a separate code path; the public scanner can never reach them (SSRF guard blocks loopback/private). | Shows KEX vs authentication separately; real negotiation. |
| D6 | **Scanner**: strict URL parse → IDNA → DNS resolve (timeout) → reject any non-global IP (incl. metadata, CGNAT, mapped/6to4/NAT64 embeddings) → connect to the *validated IP* with SNI=hostname (rebinding-safe) → at most 9 handshakes + 1 HEAD request over TLS, no redirects followed, 64 KiB header cap. Per-client rate limit, global concurrency 2, queue 20, per-scan timeout. | Prompt §10 scanner security. |
| D7 | **Readiness model** = 100 pts / 6 categories, unknown ≠ fail, coverage % reported separately. Findings & migration recommendations are pure functions of observations (deterministic, unit-tested). | Transparency & reproducibility. |
| D8 | **Jobs**: in-process bounded `ThreadPoolExecutor` queue with cancellation flags + timeouts, state persisted in DB. | No Redis/Celery needed for single-node demo. |
| D9 | **PDF reports** with ReportLab (BSD) server-side; JSON/CSV exports; assessment export schema `latticezero.assessment/v1` in `packages/shared/schemas/` for future QuantumGovern import. | No headless browser dependency. |
| D10 | **Modes**: `LZ_MODE=local` (default, single user, binds 127.0.0.1) vs `public` (secret reveal disabled, history listing disabled, lower limits, demo seeding disabled). No auth in local mode; public multi-user persistence is out of scope and documented. | Prompt §20, §24. |
| D11 | Frontend calls same-origin `/api/v1/*`; Next.js rewrites to `LZ_API_ORIGIN`. No cookies, but cross-site writes are still refused via `Sec-Fetch-Site`, and a Host / `X-Forwarded-Host` allow-list blocks DNS rebinding. `src/proxy.ts` drops client-sent `X-Forwarded-For` unless `LZ_TRUST_FORWARDED_FOR=1`. CORS restricted to configured web origin for direct access. | Simple CSP (`connect-src 'self'`); security review 2026-12. |
| D12 | **Signed results**: `/signatures/verify` returns an HMAC attestation (per-process random key, 1 h); the signature-verification PDF accepts only that, so a report cannot assert a verification that never ran. | Security review 2026-12. |

## 3. Repository layout

```
apps/api/            FastAPI service (package `latticezero`), tests, alembic, Dockerfile
apps/web/            Next.js app (App Router), Vitest + Playwright tests, Dockerfile
services/tls-lab/    lab.py (cert generation + s_server supervisor), Dockerfile
packages/shared/     schemas/latticezero-assessment.v1.schema.json
docs/                ARCHITECTURE, API, DESIGN, FORMATS, THREAT_MODEL
.github/             workflows (CI), issue/PR templates
```

### Backend module map (`apps/api/latticezero/`)

| Module | Purpose |
|---|---|
| `config.py`, `db.py`, `models.py`, `main.py`, `security.py`, `jobs.py`, `errors.py` | Foundation |
| `native/openssl.py` | Locate + load OpenSSL ≥ 3.5, version gate |
| `native/evp.py` | EVP KEM + signature (ctypes) |
| `crypto/engine.py` | Provider registry, KEM/signature/AEAD/KDF/classical API |
| `crypto/package.py`, `crypto/sigfile.py` | `.lzero` and `.lzsig` formats |
| `routers/{kem,encryption,files,signatures}.py` | Lab APIs |
| `native/tls.py`, `scanner/*` (incl. `demo.py`, `persist.py`), `routers/{tls_lab,scans,readiness,migration}.py`, `services/tls-lab/` | TLS lab, scanner, scoring, roadmap, demo data |
| `attest.py` | Server-signed attestations for reports |
| `bench/*`, `reports/*`, `routers/{benchmarks,reports,dashboard,settings,demo,algorithms}.py`, `data/algorithms.json` | Benchmarks, reports, dashboard, explorer data |

## 4. Status

| Phase | State |
|---|---|
| 0 Discovery & spikes | ✅ done |
| 1 Foundation + crypto engine | ✅ done (51 KATs) |
| 2 Lab + hybrid TLS | ✅ done |
| 3 Scanner + assessment | ✅ done |
| 4 Benchmarks + education | ✅ done |
| 5 Frontend + reports | ✅ done (18 routes) |
| 6 Security, perf, release | ✅ two security and bug review rounds done and fixed; Docker stack not yet run locally |
