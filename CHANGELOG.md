# Changelog

All notable changes to LatticeZero are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- Rate limits can no longer be bypassed with a spoofed `X-Forwarded-For`: the web server drops the client's copy unless `LZ_TRUST_FORWARDED_FOR=1`, and the API takes the right-most untrusted hop.
- The rate-limit table evicts idle clients, is capped, and counts IPv6 clients per /64.
- Signature-verification PDFs are built only from a server-signed attestation (new `attestation` field on `/signatures/verify`), so they cannot be forged.
- DNS-rebinding guard (`LZ_ALLOWED_HOSTS`) on `Host` and the proxy's `X-Forwarded-Host`; cross-site writes refused via `Sec-Fetch-Site`.
- Scanner: Azure WireServer address blocked; refusals no longer reveal which private range a name resolves to; DNS lookups bounded (503 `dns_busy`).
- TLS lab: keys generated owner-only, CA private keys deleted after issuing, lab runs as its own uid and shares only `ca.crt` with the API.
- Public mode: `DELETE /demo`, `DELETE /scans/{id}` and the OpenAPI schema are disabled; dev and start scripts bind to 127.0.0.1.
- Uvicorn runs with `--no-proxy-headers`, so a forged `X-Forwarded-For` can no longer rewrite the client address before the API's own check; values that are not addresses share one rate-limit bucket.
- The web server strips forwarding headers on every path (an `/API/...` spelling no longer skips it), and `X-Forwarded-Host` is checked whoever the peer is.
- Signature key generation and signing have their own limits (30 a minute each).
- PDF reports cap each field at 1,000 characters, so a scanned site with a huge certificate subject cannot break report generation.

### Fixed
- Mobile layout: no horizontal overflow at 320–375 px on any page; readiness band legend and algorithm picker alignment.
- The algorithm explorer finds families by parameter-set name (e.g. "ML-KEM-768"); Ctrl+K no longer crashes.
- Text files normalised to LF, enforced by `.gitattributes`.
- Dashboard totals and lists leave out scans run with history turned off.
- Cancelling a queued benchmark records it as cancelled straight away.
- `/capabilities` reports the saved "reveal secrets" setting, not just the mode.
- Re-seeding demo data no longer duplicates its activity entries.
- A CA bundle that cannot be loaded on this host makes chain trust "unknown", not "untrusted".
- Migration commands bracket IPv6 addresses and skip SNI for IP targets; the observed profile no longer prints "None".
- Breadcrumbs place scan results and algorithm pages under their parent pages.

## [0.1.0] — 2026-12-08

First public-ready release.

### Added
- Post-quantum cryptographic laboratory: ML-KEM-512/768/1024 key encapsulation, KEM-DEM message encryption (HKDF-SHA-384 → AES-256-GCM), versioned `.lzero` package format.
- File encryption and decryption for arbitrary binary files (bounded size, in-memory processing).
- Digital signatures: ML-DSA-44/65/87, all twelve SLH-DSA parameter sets, RSA-PSS-3072, ECDSA P-256 and Ed25519; detached `.lzsig` files; tamper demonstration; classical vs post-quantum comparison.
- Hybrid TLS laboratory with three real OpenSSL 3.5 endpoints (classical X25519, hybrid X25519MLKEM768 with fallback, hybrid + ML-DSA-65 certificate).
- Website quantum-readiness scanner with SSRF/DNS-rebinding protections, findings, a transparent 100-point readiness model with coverage and confidence, and a six-stage technical migration roadmap.
- Benchmarking engine (KEM, key agreement, signatures, AEAD, TLS handshakes) with statistics and CSV/JSON/PDF export.
- PDF reports, versioned `latticezero.assessment/v1` JSON export.
- Interactive playground, algorithm explorer, quantum threat simulator, dashboard, documentation, settings.
- Docker Compose deployment, GitHub Actions CI, threat model.
