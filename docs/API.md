# LatticeZero HTTP API contract — v1

Base path `/api/v1`. JSON unless stated. OpenAPI is served at `/api/docs` and `/api/openapi.json` in local mode only.
Frontend calls same-origin `/api/v1/...` (Next.js rewrite). TypeScript mirrors live in `apps/web/src/lib/api/types.ts`.

## Conventions

- **Binary values** in JSON: standard base64 (`*_b64`). Keys: PEM strings (`*_pem`, SPKI / PKCS#8). Hashes: lowercase hex.
- **Timing**: `timing_ms` objects with float milliseconds measured with `time.perf_counter()` around the real operation only.
- **Errors**: HTTP 4xx/5xx with body `{"error": {"code": "snake_case", "message": "Human readable, no secrets", "details": {...}?}}`.
  Codes:
  - Input: `validation_error` (422), `bad_request` (400), `unsupported_media_type` (415), `unsupported_algorithm` (400), `invalid_key` (400), `malformed_package` (400), `malformed_signature` (400), `invalid_ciphertext` (400), `authentication_failed` (400 — used for any AEAD/decapsulation failure, deliberately generic), `payload_too_large` (413).
  - Scanner targets: `invalid_target`, `port_not_allowed`, `target_not_allowed` (refused address; the message never names the private range a hostname resolved to), `dns_resolution_failed` (all 400); `dns_busy` (503, every DNS worker is busy).
  - Reports: `invalid_attestation`, `attestation_expired` (400).
  - Request guards (all endpoints): `invalid_host` (400, `Host` or any `X-Forwarded-Host` value not in `LZ_ALLOWED_HOSTS`), `cross_site_request` (403, a non-GET request with `Sec-Fetch-Site: cross-site` or `same-site`), `rate_limited` (429, with `Retry-After`).
  - State: `not_found` (404), `conflict` (409), `disabled_in_public_mode` (403), `queue_full` (503), `engine_unavailable` (503), `lab_unavailable` (503), `internal_error` (500).
- **Rate limits** are per client address (IPv6 per /64), in memory: 120 API calls a minute overall (`LZ_RATE_LIMIT_PER_MINUTE`), 6 scan submissions (`LZ_SCAN_RATE_PER_MINUTE`), 20 benchmark runs, 30 reports, 12 signature comparisons, 30 signature key generations and 30 signing requests. The client address is the TCP peer, or the right-most untrusted `X-Forwarded-For` hop when the peer is in `LZ_TRUSTED_PROXY_CIDRS`.
- **Timestamps**: ISO-8601 UTC strings.
- **Enums** (exact strings):
  - KEM: `ML-KEM-512`, `ML-KEM-768` (default), `ML-KEM-1024`
  - Signature: `ML-DSA-44`, `ML-DSA-65` (default), `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`, `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`; classical: `RSA-PSS-3072`, `ECDSA-P256`, `Ed25519`
  - Classical key agreement (bench only): `X25519`, `ECDH-P256`
  - Symmetric (bench only): `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`
  - Severity: `critical` | `high` | `medium` | `low` | `info`; Confidence: `high` | `medium` | `low`
  - Job status: `queued` | `running` | `completed` | `failed` | `cancelled`

## System

### `GET /health` → `{status: "ok", version: "0.1.0", time}`

### `GET /capabilities`
```json
{
  "app": {"name": "LatticeZero", "version": "0.1.0", "scanner_version": "0.1.0", "mode": "local"},
  "processing": "server",            // operations run in the LatticeZero API process
  "providers": [
    {"id": "pyca", "name": "pyca/cryptography", "version": "51.0.1", "backend": "OpenSSL 4.1.1 ...", "available": true, "error": null},
    {"id": "openssl-evp", "name": "OpenSSL EVP (native)", "version": "OpenSSL 3.5.9 ...", "available": true, "error": null}
  ],
  "algorithms": [{"id": "ML-KEM-768", "category": "kem|signature|key_agreement|symmetric|kdf", "provider": "pyca", "available": true, "standard": "FIPS 203"}],
  "tls": {"available": true, "openssl": "OpenSSL 3.5.9 ...", "groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "secp256r1", "secp384r1"]},
  "limits": {"max_message_bytes": 65536, "max_file_bytes": 26214400, "max_bench_iterations": 500, "scan_rate_per_minute": 6},
  "features": {"reveal_secrets": true, "scan_history": true, "demo_data": true}
}
```

## Key encapsulation (FIPS 203)

### `POST /kem/keygen` `{algorithm?: KEM}`
→ `{algorithm, provider, public_key_pem, private_key_pem, public_key_b64, fingerprint, sizes: {public_key, private_key, ciphertext, shared_secret}, timing_ms: {keygen}}`
- `fingerprint` = SHA-256 hex of raw public key. `sizes.private_key` = raw expanded decapsulation-key size from FIPS 203 table, `sizes.*` measured from produced bytes where possible.

### `POST /kem/encapsulate` `{public_key_pem, reveal_secret?: bool}`
→ `{algorithm, ciphertext_b64, secret_fingerprint, shared_secret_b64?: string|null, sizes: {ciphertext, shared_secret}, timing_ms: {encapsulate}}`
- `secret_fingerprint` = first 16 hex chars of SHA-256(`"latticezero/fp/v1" || ss`) so both sides can be compared without revealing the secret. `shared_secret_b64` only when `reveal_secret` and `features.reveal_secrets`.

### `POST /kem/decapsulate` `{private_key_pem, ciphertext_b64, reveal_secret?: bool}`
→ `{algorithm, secret_fingerprint, shared_secret_b64?, timing_ms: {decapsulate}}`
- Note: ML-KEM implicit rejection — a modified ciphertext yields a *different* pseudo-random secret, not an error. UI explains this.

## Message encryption (KEM-DEM, see FORMATS.md)

### `POST /encryption/encrypt` `{public_key_pem, plaintext: string (UTF-8, ≤ max_message_bytes)}`
→
```json
{"algorithm": "ML-KEM-768", "kdf": "HKDF-SHA-384", "aead": "AES-256-GCM",
 "package_b64": "...", "armored": "-----BEGIN LATTICEZERO MESSAGE-----\n...\n-----END LATTICEZERO MESSAGE-----",
 "fields": {"version": 1, "kem_ciphertext_b64": "...", "salt_b64": "...", "nonce_b64": "...", "metadata": {"type": "message", "created_at": "..."}, "ciphertext_b64": "...", "tag_b64": "..."},
 "sizes": {"plaintext": 12, "kem_ciphertext": 1088, "header": 1220, "package": 1248, "overhead": 1236},
 "timing_ms": {"encapsulate": 0.1, "kdf": 0.01, "encrypt": 0.02, "total": 0.2}}
```

### `POST /encryption/decrypt` `{private_key_pem, package: string (armored or base64)}`
→ `{plaintext, algorithm, metadata, authenticated: true, timing_ms: {decapsulate, kdf, decrypt, total}}`; failure → 400 `authentication_failed` / `malformed_package`.

## File encryption — multipart/form-data

### `POST /files/encrypt` fields: `file` (binary), `public_key_pem` (text)
→ `200 application/octet-stream` body = `.lzero` package. Headers:
- `Content-Disposition: attachment; filename="<original>.lzero"`
- `X-LZ-Result: <base64(JSON)>` JSON = `{algorithm, original_name, original_size, package_size, sha256, timing_ms: {encapsulate, kdf, encrypt, total}}`

### `POST /files/decrypt` fields: `file` (.lzero), `private_key_pem`
→ `200 application/octet-stream` original bytes, `Content-Disposition` with sanitized original filename from authenticated metadata, `X-LZ-Result` = `{algorithm, original_name, original_size, sha256, integrity_verified: true, timing_ms: {decapsulate, kdf, decrypt, total}}`. Errors as JSON.

### `POST /files/inspect` field `file` → `{version, algorithm, kdf, aead, kem_ciphertext_size, salt_b64, nonce_b64, metadata, payload_size, header_size, total_size}` (non-secret header parse; no key needed).

## Digital signatures (FIPS 204 / 205 + classical)

### `POST /signatures/keygen` `{algorithm?: Signature}` → `{algorithm, provider, public_key_pem, private_key_pem, fingerprint, sizes: {public_key, private_key, signature}, timing_ms: {keygen}}`

### `POST /signatures/sign`
- JSON `{private_key_pem, message: string}` or multipart (`file`, `private_key_pem`).
→ `{algorithm, signature_b64, signature_file: {...lzsig JSON...}, message_sha256, sizes: {message, signature}, timing_ms: {sign}}`

### `POST /signatures/verify`
- JSON `{public_key_pem, message: string, signature_b64?: string, signature_file?: object}` or multipart (`file`, `signature` (.lzsig file), `public_key_pem`).
→ `{valid: bool, algorithm, message_sha256, public_key_fingerprint, reason: string|null, timing_ms: {verify}, attestation: string}` (an invalid signature is **200** with `valid:false`; malformed inputs are 400).
`attestation` is `base64url(payload).base64url(HMAC-SHA-256)` over this result plus `issued_at`. The key is random per API process and never stored, so it stops working after a restart and after one hour.

### `POST /signatures/compare` `{algorithms?: Signature[], message?: string}`
One real keygen/sign/verify per algorithm (≤ 8 algorithms). → `{message_size, results: [{algorithm, family: "pqc"|"classical", provider, sizes: {public_key, private_key, signature}, timing_ms: {keygen, sign, verify}, valid}]}`

## Hybrid TLS lab

### `GET /tls/lab/endpoints` → `[{id: "classical"|"hybrid"|"pq-auth", name, description, host, port, server_groups: [..], certificate_algorithm: "ECDSA P-256"|"ML-DSA-65", status: "up"|"down"}]`

### `GET /tls/lab/client-profiles` → `[{id: "classical"|"hybrid"|"hybrid-p256"|"hybrid-p384", name, groups: ["X25519MLKEM768","X25519"]}]`

### `POST /tls/lab/handshake` `{endpoint_id, client_profile}` → `TLSObservation`

### `POST /tls/lab/compare` `{endpoint_id?: string}` → `{classical: TLSObservation, hybrid: TLSObservation}` (same endpoint, two client profiles; default endpoint `hybrid`)

### `GET /tls/lab/verification` → `{commands: [{label, command}], deployment: [{surface: "lab_endpoint"|"app_frontend"|"reverse_proxy"|"public_edge", status: "confirmed_hybrid"|"classical"|"not_tls"|"unverified", evidence}]}`

### TLSObservation
```json
{"ok": true, "error": null, "error_code": null,
 "target": {"host": "localhost", "ip": "127.0.0.1", "port": 8442, "sni": "localhost"},
 "offered_groups": ["X25519MLKEM768", "X25519"],
 "tls_version": "TLSv1.3", "group": "X25519MLKEM768", "group_kind": "hybrid_pqc|pqc|classical|unknown",
 "cipher_suite": "TLS_AES_256_GCM_SHA384", "peer_signature_algorithm": "ecdsa_secp256r1_sha256",
 "handshake_ms": 1.62, "bytes_sent": 1508, "bytes_received": 1866, "hello_retry": false,
 "certificate": {"subject": "CN=localhost", "issuer": "CN=LatticeZero Lab CA", "serial": "..", "not_before": "..", "not_after": "..", "days_remaining": 29,
                 "public_key_algorithm": "EC|RSA|Ed25519|ML-DSA-65|...", "public_key_bits": 256, "curve": "secp256r1"|null,
                 "signature_algorithm": "ecdsa-with-SHA256", "san": ["localhost"], "sha256": "...", "is_pqc": false},
 "chain": [ {"subject", "issuer", "public_key_algorithm", "public_key_bits", "signature_algorithm", "not_after"} ],
 "verification": {"trusted": true, "code": 0, "message": "ok", "hostname_match": true},  // trusted: null when this host could not load its CA bundle
 "measured_at": "..."}
```

## Website scanner

### `POST /scans` `{target: string (domain or https URL), port?: int, authorized: true}` → `202 {id, status: "queued"}`
- `authorized` must be `true` (user confirms authority to assess). `port` only accepted if in `LZ_SCANNER_ALLOWED_PORTS` (default `443`).

### `GET /scans?limit=20&offset=0` → `{items: [ScanSummary], total}`
`ScanSummary = {id, target, host, status, pqc_status, score, coverage, band, created_at, finished_at, is_demo}`

### `GET /scans/{id}` → `Scan`
```json
{"id": "uuid", "target": "https://example.com", "host": "example.com", "port": 443, "resolved_ips": ["93.184.215.14"], "ip": "93.184.215.14",
 "status": "completed", "error": null, "created_at", "started_at", "finished_at", "duration_ms", "scanner_version": "0.1.0", "is_demo": false,
 "pqc_status": "hybrid_confirmed|classical_only|hybrid_not_negotiated|connection_failed|inconclusive|unsupported_test",
 "probes": [{"id": "hybrid-preferred", "label": "...", "purpose": "...", "observation": TLSObservation}],
 "tls": {"versions": {"TLSv1.3": "supported|not_supported|error|not_tested", "TLSv1.2": "...", "TLSv1.1": "...", "TLSv1.0": "..."},
         "negotiated_group": "X25519MLKEM768", "classical_group": "x25519",
         "hybrid_groups": {"X25519MLKEM768": "negotiated|not_negotiated|error", "SecP256r1MLKEM768": "...", "SecP384r1MLKEM1024": "..."},
         "cipher_suite": "...", "certificate": {...}, "chain": [...], "verification": {...}},
 "http": {"status": 200, "headers": {"strict-transport-security": "...", ...}, "hsts": {"present": true, "max_age": 31536000, "include_subdomains": true, "preload": false}, "error": null},
 "findings": [Finding], "readiness": Readiness, "limitations": ["Public scans observe the edge (CDN / reverse proxy) ..."]}
```
### `POST /scans/{id}/cancel` → `{id, status}`; `DELETE /scans/{id}` → 204; `DELETE /scans` (purge all non-demo history) → `{deleted: n}`. Both deletes are 403 `disabled_in_public_mode` in public mode.

### Finding
`{id: "LZ-KEX-001", title, severity, category: "key_establishment|protocol|authentication|symmetric|certificate|http", description, evidence: [{label, value}], business_impact, remediation, references: [{label, url}], confidence}`

### `GET /readiness/{scan_id}` → `Readiness`
```json
{"score": 62, "max_score": 100, "coverage": 90, "band": {"id": "transitioning", "label": "Transitioning", "range": [50, 74], "description": "..."},
 "categories": [{"id": "key_establishment", "name": "Post-quantum or hybrid key establishment", "max_points": 35, "awarded": 35, "missing": 0, "unknown": 0,
                 "confidence": "high", "methodology": "...", "evidence": ["..."], "unknowns": ["..."], "recommendations": ["..."],
                 "checks": [{"id", "label", "points", "awarded", "status": "pass|fail|partial|unknown", "detail"}]}],
 "disclaimer": "Custom engineering assessment of externally observable TLS configuration. Not a NIST compliance score; does not imply quantum security."}
```
Categories (id, name, points): `key_establishment` Post-quantum or hybrid key establishment 35 · `protocol` TLS protocol and configuration 20 · `authentication` Authentication and signature readiness 20 · `symmetric` Symmetric cryptographic configuration 10 · `certificate` Certificate management indicators 10 · `http` Supporting HTTPS security controls 5. `coverage` is 100 minus the points of checks that could not be observed; unknown checks score neither pass nor fail.

Bands: 0–24 `early_stage` Early-stage · 25–49 `developing` Developing · 50–74 `transitioning` Transitioning · 75–89 `advanced_transition` Advanced transition · 90–100 `high_observed_readiness` High observed readiness.

### `GET /migration/{scan_id}` → `{scan_id, target, generated_at, stages: [{id: 1..6, key: "discovery|prioritisation|preparation|pilot|production|validation", name, summary, recommendations: [Recommendation]}]}`
`Recommendation = {id: "LZ-REC-001", finding_id: "LZ-KEX-001"|null, title, description, technical_impact, priority: "critical|high|medium|low", action, dependencies: [..], compatibility: string, complexity: "low|medium|high", verification: string, references: [{label, url}]}`

### `GET /scans/{id}/export?format=json|csv` → `latticezero.assessment/v1` JSON (schema in `packages/shared/schemas/`) or CSV of findings.

## Benchmarks

### `POST /benchmarks` `{category: "kem"|"signature"|"symmetric"|"key_agreement"|"tls", algorithms: string[], iterations: 1..500, warmup: 0..50, payload_bytes?: 16..16777216}` → `202 {id, status}`
- `tls` algorithms = lab client profiles (`classical`, `hybrid`) against the `hybrid` lab endpoint.

### `GET /benchmarks?limit&offset` → `{items: [{id, category, algorithms, status, created_at, is_demo}], total}`
### `GET /benchmarks/{id}` →
```json
{"id", "status", "progress": 0.0..1.0, "category", "config": {...}, "created_at", "finished_at", "error", "is_demo",
 "environment": {"platform", "machine", "cpu", "cpu_count", "python", "providers": [...]},
 "results": [{"algorithm", "provider", "operation": "keygen|encapsulate|decapsulate|sign|verify|encrypt|decrypt|derive|handshake",
              "stats": {"n", "min", "max", "mean", "median", "stdev", "p95"}, "unit": "ms", "samples": [..≤500..],
              "throughput_mib_s": null|float}],
 "sizes": [{"algorithm", "public_key", "private_key", "ciphertext": null|int, "signature": null|int, "shared_secret": null|int, "source": "measured"}],
 "reference_sizes": [{"algorithm", "public_key", "private_key", "ciphertext", "signature", "source": "FIPS 203 Table 3"}],
 "notes": ["Memory usage of native code is not reliably measurable from Python and is not reported."]}
```
Additive fields: top-level `algorithms`; `sizes[].public_key_encoding` / `private_key_encoding` (private key sizes are PKCS#8 DER and differ by provider — seed-only vs expanded); `tls_summary` (per profile: group, median bytes, ok/failed counts) for `tls` runs.
### `POST /benchmarks/{id}/cancel`; `GET /benchmarks/{id}/export?format=json|csv`

## Reports

### `GET /reports/{kind}/{id}?format=pdf|json|csv`
`kind` ∈ `readiness`, `tls`, `migration`, `consolidated` (id = scan id), `benchmark` (id = benchmark id). PDF is light-theme, paginated.
### `POST /reports/signature-verification` `{attestation: string, file_name?: string}` → PDF.
Every fact in the report (validity, algorithm, hashes, timing, verification time) comes from the signed attestation returned by `/signatures/verify`; a client cannot submit its own `valid` flag. `file_name` is printed as a label the user supplied. Errors: `invalid_attestation`, `attestation_expired`.
### `GET /reports` → `{items: [{id, kind, subject_id, format, created_at, title}]}` (report generation log, metadata only)

## Dashboard, settings, demo, explorer

### `GET /dashboard`
```json
{"totals": {"scans": 0, "completed_scans": 0, "hybrid_confirmed": 0, "avg_score": null, "avg_coverage": null, "benchmark_runs": 0},
 "recent_scans": [ScanSummary], "score_distribution": [{"band": "early_stage", "label": "Early-stage", "count": 0}],
 "group_usage": [{"group": "X25519MLKEM768", "count": 3}], "certificate_algorithms": [{"algorithm": "EC P-256", "count": 2}],
 "recent_findings": [{"scan_id", "target", "id", "title", "severity"}], "activity": [{"kind", "summary", "created_at"}],
 "has_demo_data": false}
```
**Public mode (D10):** `GET /benchmarks`, `GET /reports` and the dashboard's `recent_scans`, `recent_findings` and `activity` return empty lists so visitors never see each other's targets; aggregates remain.
### `GET /settings` / `PUT /settings` `{retention_days: 1..3650, persist_scan_history: bool, default_kem, default_signature, reveal_secrets: bool}` (PUT → 403 in public mode)
### `POST /demo/seed` → `{seeded: n}` · `DELETE /demo` → `{deleted: n}` (demo rows have `is_demo=true`, targets under `*.demo.invalid`; both 403 in public mode)
### `GET /algorithms` → `[AlgorithmRef]` · `GET /algorithms/{id}` → `AlgorithmRef`
`AlgorithmRef = {id, name, family, category: "kem"|"signature"|"key_agreement"|"symmetric"|"hash"|"kdf", standard: [{label, url}], summary, purpose, parameter_sets: [{name, security_category?, public_key?, private_key?, ciphertext?, signature?, shared_secret?, notes?}], security_assumptions, quantum_considerations, use_cases: [], implementation_notes: [], migration_alternatives: [], quantum_status: "quantum_resistant"|"quantum_vulnerable"|"reduced_margin"}`
