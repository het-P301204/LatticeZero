# LatticeZero threat model

Scope: the LatticeZero web app (`apps/web`), API (`apps/api`), native OpenSSL bindings and the TLS laboratory (`services/tls-lab`), in the two supported deployment modes (`local` single-user workstation, `public` shared demonstration). Method: assets → trust boundaries → STRIDE-style threats per boundary → controls → residual risk. Status reflects the code in this repository; it is **not** an independent audit.

## 1. Assets

| Asset | Sensitivity | Where it exists |
|---|---|---|
| Private keys generated in the lab | High (user-owned) | API process memory during a request; returned to the browser; never persisted server-side |
| KEM shared secrets, derived AES keys | High | API process memory during a request only (revealed to the browser only on explicit request in local mode) |
| Plaintext messages / files and decrypted output | High | Request/response bodies in memory; never written to disk or DB |
| Scan results, findings, readiness scores | Low–medium (may reveal what a user assessed) | SQLite DB, subject to retention |
| Benchmark results, settings, activity log | Low | SQLite DB |
| TLS lab CA private key | Low (lab only, runtime-generated) | `var/tls-lab/`, gitignored, regenerated per deployment |
| Host network position | High | The API can open outbound TLS connections (scanner) |

## 2. Trust boundaries

1. Browser ⇄ Next.js server (untrusted input; CSP-protected UI; loopback-only in local mode).
2. Next.js ⇄ API (`/api/*` rewrite). Next.js drops any client-sent `X-Forwarded-For` unless `LZ_TRUST_FORWARDED_FOR=1` says a reverse proxy in front writes it; the API reads that header only from configured proxy CIDRs and takes the right-most untrusted hop.
3. API ⇄ native OpenSSL (ctypes; memory safety of the binding).
4. API ⇄ the Internet (scanner targets are attacker-controllable).
5. API ⇄ TLS lab (fixed allow-list; separate code path).
6. Build/supply chain (npm, PyPI, base images, OpenSSL).

## 3. Threats and controls

### T1 — Cryptographic misuse
| Threat | Control |
|---|---|
| Hand-rolled or weak primitives | Only pyca/cryptography and OpenSSL ≥ 3.5 EVP; no primitive code in repo (D1). |
| AES-GCM nonce reuse | Each package uses a fresh ML-KEM encapsulation + random HKDF salt ⇒ single-use key; random 96-bit nonce from the OS CSPRNG. |
| Header/metadata tampering, algorithm substitution | Entire header incl. algorithm ids, KEM ciphertext, salt, nonce and metadata is GCM AAD; HKDF `info` binds format version + algorithms; strict parser rejects unknown ids, wrong lengths, trailing data. |
| Oracle on decryption failures | All decapsulation/AEAD failures surface as one generic `authentication_failed`; ML-KEM implicit rejection preserved. |
| Confusing KEM with encryption, or hybrid KEX with PQ authentication | Terminology enforced in UI/docs; TLS results show key exchange and certificate authentication as separate properties. |
| Misplaced trust in public keys / signatures | UI states that public keys must be verified out of band and that signatures prove integrity/possession, not legal identity. |
| ctypes memory bugs (use-after-free, leaks) | Owning wrappers with `weakref.finalize`, `try/finally` frees, buffers sized from OpenSSL length queries, `OPENSSL_cleanse` on secret C buffers. Residual: Python `bytes` copies of secrets cannot be wiped. |

### T2 — Malicious file inputs
Upload size limits (middleware + per-endpoint), files treated as opaque bytes (never parsed, executed, decompressed or extracted), processed in memory, sanitised download filenames (RFC 6266, no path components/control chars), strict `.lzero` parser with bounded metadata. Content-Type of downloads is always `application/octet-stream` with `nosniff`.

### T3 — Untrusted scan targets (SSRF and abuse)
| Threat | Control |
|---|---|
| SSRF to internal services / cloud metadata | Scheme allow-list, no userinfo, IDNA, port allow-list (443), DNS resolution then reject if **any** address is non-global (private, loopback, link-local, CGNAT, reserved, multicast, metadata, IPv4-mapped/6to4/Teredo/NAT64 embeddings, numeric-IP tricks). |
| DNS rebinding | Connect only to the validated, pinned IP; SNI/Host use the hostname. |
| Reaching the TLS lab via the scanner | Lab is loopback/private and therefore rejected by the SSRF guard; lab handshakes use a separate fixed allow-list API. |
| Redirect to internal hosts | Redirects are never followed; status and `Location` are only reported. |
| Using the scanner as an attack tool | Fixed low-impact probe set (~9 connections), no port scanning or cipher enumeration loops, per-client rate limit, global concurrency 2, bounded queue, per-scan deadline, explicit "I am authorised" confirmation. |
| Mapping internal DNS through error messages | A name that resolves to a non-public address is refused with a generic message that does not say which range it fell in. |
| Stalling the scanner with slow DNS | At most four lookups in flight (5 s timeout each); further submissions get 503 `dns_busy` instead of queueing behind lookups that cannot be cancelled. |
| Response bombs | 64 KiB header cap, socket timeouts, no body download. |

### T4 — Backend resource exhaustion
Request body cap, per-client rate limiting (in-memory, single process; IPv6 clients counted per /64; Uvicorn runs with `--no-proxy-headers` so only the API decides which `X-Forwarded-For` hop to trust, and the web server strips the client's forwarding headers on every path; the table evicts idle clients and is capped, so address rotation cannot grow it without bound), bounded job queues (503 `queue_full`), benchmark iteration clamps + global time budget + per-algorithm caps for slow SLH-DSA variants, payload size clamps, single-worker benchmark pool. Residual: in-memory limits reset on restart and are per-process.

### T5 — Sensitive data exposure
No secrets in logs or DB (activity log stores algorithm + operation only); validation errors never echo input; `Cache-Control: no-store` on all API responses; secret reveal disabled in public mode; private keys in the browser live in React state only (not localStorage) and can be cleared; PDF reports never include keys, secrets or plaintext. A signature-verification PDF can only be produced from a server-signed attestation (HMAC-SHA-256, per-process random key, one-hour lifetime) of a verification the API itself performed, so a client cannot mint a "valid" report. In Compose the TLS lab's leaf keys stay in a volume only the lab mounts (different uid); the API receives only the CA bundle, and the lab CA private keys are deleted once the leaves are signed. Server-side processing is disclosed in the UI — LatticeZero makes **no** end-to-end-encryption or zero-knowledge claim.

### T6 — Cross-user information leakage
`local` mode assumes a single trusted user on loopback. `public` mode disables history listing, settings writes, demo seeding and secret reveal; scan records are retrievable only by unguessable UUID. Multi-user accounts, authentication and per-user isolation are **out of scope** and documented as a limitation — do not expose a `local`-mode instance to a network.

### T7 — Web application attacks
CSP (`default-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`, `base-uri` and `form-action` `'self'`; scripts still allow `'unsafe-inline'`, see residual risks), React output encoding (no `dangerouslySetInnerHTML`), X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, restricted CORS without credentials. There are no cookies or sessions, but a cross-site page can still send simple requests, so the API refuses any non-GET request whose `Sec-Fetch-Site` is `cross-site` or `same-site` (403 `cross_site_request`). DNS rebinding is blocked by a Host allow-list (`LZ_ALLOWED_HOSTS`) that the API applies to both `Host` and `X-Forwarded-Host` whenever it is present (400 `invalid_host`).

### T8 — Dependency and supply-chain compromise
Pinned versions (`requirements*.txt`, `package-lock.json`), CI runs OSV-Scanner (dependencies), Gitleaks (secrets), `npm audit`, Ruff/ESLint; minimal base images; non-root containers; OpenSSL version gate (≥ 3.5) at runtime.

### T9 — Incorrect security conclusions
Readiness is a transparent custom model, not a compliance score; unknowns are excluded rather than scored as pass/fail; coverage and confidence are shown with every score; scans document that they observe the public edge (CDN/proxy), not origin infrastructure; failed hybrid negotiation is reported as "not negotiated under tested conditions", never as proof of absence; benchmark numbers are measured on the user's machine with environment details and are never synthesised; demo data is flagged everywhere it appears.

## 4. Residual risks / known limitations

- Secrets transit Python objects that cannot be zeroised; the process is trusted.
- In-memory rate limiting is per-process and resets on restart. Without a reverse proxy that writes `X-Forwarded-For`, every browser shares the Next.js server's bucket, which suits local mode but not a public deployment.
- The CSP allows inline scripts (`'unsafe-inline'`), which the Next.js App Router and the theme script need without per-request nonces. No injection sink is known; nonce-based CSP is future work.
- In local mode `/api/docs` loads Swagger UI from cdn.jsdelivr.net without subresource integrity. It is disabled in public mode.
- CI actions are pinned by tag, not commit SHA.
- No authentication — `local` mode must stay on loopback; `public` mode is a demonstration posture, not a multi-tenant service.
- Scanner observations depend on network path, CDN behaviour and client offer order; results can differ between vantage points.
- Lab certificates are self-signed for the lab CA by design; they are trusted only by the lab client path.
