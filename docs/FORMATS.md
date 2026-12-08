# LatticeZero formats — `.lzero` v1 and `.lzsig` v1

Byte-level specification of the encrypted package (`.lzero`) and the detached signature document
(`.lzsig`), with security rationale and explicit non-goals.
Implementation: `apps/api/latticezero/crypto/package.py`, `apps/api/latticezero/crypto/sigfile.py`.
Conformance and tamper tests: `apps/api/tests/crypto/`.

Conventions: all integers are **unsigned big-endian**. `||` is concatenation. Strings are ASCII
unless stated. Sizes are in bytes.

---

## 1. `.lzero` — KEM-DEM encrypted package (version 1)

### 1.1 Construction

```
(kem_ct, ss)  = ML-KEM.Encaps(ek)                              # fresh for every package
salt          = random(32)                                     # OS CSPRNG
nonce         = random(12)
key           = HKDF-SHA-384(IKM = ss, salt = salt, info = INFO, L = 32)
header        = fixed(24) || salt || nonce || kem_ct || metadata
payload       = AES-256-GCM-Encrypt(key, nonce, plaintext, AAD = header)   # ciphertext || 16-byte tag
package       = header || payload
INFO          = "LatticeZero/v1/lzero/" || KEM name || "/" || AEAD name || "/payload-key"
```

Example `INFO` for ML-KEM-768: `LatticeZero/v1/lzero/ML-KEM-768/AES-256-GCM/payload-key` (ASCII,
no terminator). The same container carries text messages and files; only the metadata differs.

### 1.2 Byte layout

| Offset | Size | Field | Value / constraint |
|---:|---:|---|---|
| 0 | 8 | `magic` | `89 4C 5A 45 52 4F 0D 0A` (`\x89LZERO\r\n`; the high byte and CR LF detect 7-bit and newline-mangling transports) |
| 8 | 1 | `version` | `0x01` |
| 9 | 1 | `kem_id` | see §1.3 |
| 10 | 1 | `kdf_id` | `0x01` = HKDF-SHA-384 |
| 11 | 1 | `aead_id` | `0x01` = AES-256-GCM |
| 12 | 2 | `kem_ct_len` (u16) | must equal the ciphertext size of `kem_id` exactly |
| 14 | 2 | `metadata_len` (u16) | 2 … 4096 |
| 16 | 8 | `payload_len` (u64) | AES-GCM ciphertext length + 16; ≥ 16; ≤ limit + 16 |
| 24 | 32 | `salt` | HKDF salt |
| 56 | 12 | `nonce` | AES-GCM nonce (96-bit) |
| 68 | C | `kem_ct` | ML-KEM ciphertext, C = `kem_ct_len` |
| 68 + C | M | `metadata` | canonical JSON, UTF-8, M = `metadata_len` (§1.4) |
| 68 + C + M | P | `payload` | AES-256-GCM ciphertext ‖ 16-byte tag, P = `payload_len` |

- **Header** = bytes `[0, 68 + C + M)`. The **entire header is the AEAD associated data**.
- Total package length must equal `68 + C + M + P` exactly (no truncation, no trailing bytes).
- Header sizes for a message (54-byte metadata): ML-KEM-512 = 890, ML-KEM-768 = 1210,
  ML-KEM-1024 = 1690. Package = header + plaintext + 16.

### 1.3 Algorithm identifiers

| Field | Id | Algorithm | Ciphertext C | Notes |
|---|---|---|---:|---|
| `kem_id` | `0x01` | ML-KEM-512 (FIPS 203, category 1) | 768 | native OpenSSL EVP provider |
| `kem_id` | `0x02` | ML-KEM-768 (FIPS 203, category 3) | 1088 | default; pyca/cryptography |
| `kem_id` | `0x03` | ML-KEM-1024 (FIPS 203, category 5) | 1568 | pyca/cryptography |
| `kdf_id` | `0x01` | HKDF-SHA-384 (RFC 5869, SP 800-56C Rev. 2 two-step) | — | 32-byte output |
| `aead_id` | `0x01` | AES-256-GCM (SP 800-38D) | — | 12-byte nonce, 16-byte tag |

All other identifier values are reserved; a parser must reject them (`malformed_package`).
Shared secrets are 32 bytes for every ML-KEM parameter set.

### 1.4 Metadata

Canonical JSON: keys sorted, separators `,` and `:` without whitespace, UTF-8 without `\u` escaping
of non-ASCII, no NaN/Infinity, no duplicate keys. A parser re-encodes the parsed object and rejects
the package unless the bytes are identical. The key set is **exact** per type (no missing or extra
keys).

| Type | Keys |
|---|---|
| `message` | `type: "message"`, `created_at` |
| `file` | `type: "file"`, `created_at`, `original_name`, `content_type`, `original_size`, `sha256` |

| Key | Constraint |
|---|---|
| `created_at` | `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` (UTC), valid date. Writers emit whole seconds. |
| `original_name` | 1–255 characters, no `/` `\`, no control (Cc) or format (Cf, e.g. bidi override) characters. Writers store a sanitised basename (≤ 200 chars, Windows-reserved characters and device names neutralised, no leading dots). Readers re-sanitise before use. |
| `content_type` | lowercase `type/subtype` (parameters dropped); unknown → `application/octet-stream`. Informational only — decrypted files are always served as `application/octet-stream`. |
| `original_size` | integer (not boolean), must equal `payload_len − 16` |
| `sha256` | 64 lowercase hex: SHA-256 of the plaintext |

Examples:

```json
{"created_at":"2026-12-08T02:00:00Z","type":"message"}
{"content_type":"application/pdf","created_at":"2026-12-08T02:00:00Z","original_name":"Q3 report.pdf","original_size":1000,"sha256":"44f8…7c7f","type":"file"}
```

### 1.5 Decryption procedure

1. **Parse without any key** (rejections → `malformed_package`, or `payload_too_large` when
   `payload_len − 16` exceeds the endpoint limit):
   length ≥ 68 → magic → version → known `kem_id`/`kdf_id`/`aead_id` → `kem_ct_len` equals the KEM's
   ciphertext size → `metadata_len` in range → `payload_len` ≥ 16 and within limit → exact total length
   → metadata decodes, validates and is canonical → for files, `original_size = payload_len − 16`.
   The endpoint may also require a type (`/encryption/decrypt` → `message`, `/files/decrypt` → `file`).
2. **Key check:** the private key's KEM must equal `kem_id`, else `invalid_key` (public information).
3. `ss = ML-KEM.Decaps(dk, kem_ct)`; `key = HKDF-SHA-384(ss, salt, INFO, 32)`.
4. `plaintext = AES-256-GCM-Decrypt(key, nonce, payload, AAD = header)`.
5. Files: `len(plaintext) = original_size` and `SHA-256(plaintext) = sha256`.

Any failure in steps 3–5 raises **one generic error**, `authentication_failed`, with the same
message ("Decryption failed: wrong private key, or the package was modified"). The caller cannot tell
a wrong key from a modified KEM ciphertext, salt, nonce, metadata, ciphertext or tag.

Only after step 5 succeeds is the metadata **authenticated**. `/files/inspect` performs step 1 only
and its metadata output is unauthenticated.

### 1.6 ASCII armor (messages)

```
-----BEGIN LATTICEZERO MESSAGE-----
<standard base64 of the package, 64 characters per line, last line shorter>
-----END LATTICEZERO MESSAGE-----
```

Lines are separated by `\n`. Readers accept CRLF, surrounding whitespace, and also bare standard
base64 (whitespace and line breaks ignored); base64 is decoded strictly (alphabet and padding
validated). Armor carries no headers.

### 1.7 Limits

| Limit | Value |
|---|---|
| Metadata | 2 … 4096 bytes |
| Message plaintext | `LZ_MAX_MESSAGE_BYTES` (default 65 536) UTF-8 bytes |
| File plaintext | `LZ_MAX_FILE_BYTES` (default 25 MiB; ≤ 10 MiB in public mode) |
| Format maximum | `payload_len` is u64 but parsers always apply the endpoint limit before reading further |

The API rejects empty messages and empty files at encryption time (`validation_error`); the format
itself represents zero-length plaintext (`payload_len = 16`) and such packages decrypt normally.

---

## 2. Security rationale (`.lzero`)

**Why KEM-DEM.** ML-KEM is a key-encapsulation mechanism, not an encryption scheme: it transports a
random 32-byte secret, nothing else. Bulk data is protected by a data-encapsulation mechanism
(AES-256-GCM) keyed from that secret — the standard KEM-DEM / hybrid-encryption pattern (as in HPKE,
RFC 9180, and NIST SP 800-227). ML-KEM is IND-CCA2 secure and AES-GCM is a CCA-secure AEAD, so the
composition is IND-CCA2 secure for confidentiality and integrity of the plaintext under the
recipient's key.

**Why HKDF with a random salt.** The KEM secret is not used directly as an AES key: HKDF-SHA-384
(extract-then-expand, SP 800-56C Rev. 2 two-step KDF) derives a key that is (a) domain-separated by
`INFO` — format, version, KEM and AEAD names and the key's purpose are bound in, so the same secret can
never produce the same key for another algorithm or context (no cross-protocol or downgrade reuse); and
(b) salted with 32 fresh random bytes, which adds independent randomness and strengthens the extract
step against multi-target attacks or any weakness in a single encapsulation's randomness. The salt is
public and authenticated as part of the header.

**Why the whole header is the AAD.** Every byte that influences decryption — magic, version,
algorithm identifiers, all lengths, salt, nonce, KEM ciphertext and metadata — is covered by the GCM
tag. An attacker cannot swap algorithms (downgrade), splice a KEM ciphertext from another package,
change the declared file name, type, size or hash, or alter lengths without decryption failing. After
successful decryption no unauthenticated input remains.

**Single-use keys and nonces.** Every package performs a fresh encapsulation, so every AES key is
used for exactly one encryption and nonce reuse under one key is impossible by construction. A random
96-bit nonce is still used (defence in depth, no counter state).

**ML-KEM implicit rejection.** FIPS 203 decapsulation never reports failure for a well-formed
ciphertext: a modified ciphertext yields a pseudo-random rejection key `K̄ = J(z ‖ c)` instead.
Here that key derives a wrong AES key, the GCM tag check fails, and the caller sees the same generic
`authentication_failed` as for any other key-dependent failure. There is no decapsulation-failure
oracle and the derived secret is never exposed on the package path. (The KAT suite checks the
official ACVP rejection values, and both providers return identical `K̄`.) The raw
`/kem/decapsulate` lab endpoint deliberately shows this behaviour: a modified ciphertext returns a
different secret fingerprint, not an error.

**Recipient binding.** ML-KEM's shared secret depends on `H(ek)` and the FO re-encryption check binds
the ciphertext to the recipient's key pair; a package therefore only decrypts under the intended
key pair, and a different key of the same parameter set fails generically.

**Strict parsing.** Every field and length is validated against the identifiers before any secret
key is used; metadata must be canonical, so there is exactly one valid encoding of each header and
no parser differentials. Structural errors are public facts about the package and are reported as
`malformed_package`; nothing derived from the private key is ever reported differently.

**File integrity.** In addition to the GCM tag, the decrypted file's length and SHA-256 are checked
against the authenticated metadata, and `integrity_verified: true` is only returned when both hold.

**Secret handling.** Shared secrets and derived keys live only in process memory for the duration
of one request and are never logged, stored or returned (except the explicit local-mode educational
reveal on `/kem/*`). Python cannot guarantee zeroisation of `bytes` objects; native buffers holding
secrets are cleansed with `OPENSSL_cleanse`.

### 2.1 Non-goals and limitations

- **No sender authentication.** Anyone who has the recipient's public key can create a valid
  package; successful decryption proves integrity, not origin. Recipients must obtain and verify
  public keys through an independent trusted channel (compare the SHA-256 fingerprint). Signing is
  separate: **sign-then-encrypt** (sign the plaintext with ML-DSA, include the recipient's key
  fingerprint in the signed content to prevent surreptitious forwarding, then encrypt plaintext and
  signature) is out of scope for v1.
- **Metadata is authenticated, not confidential.** File name, content type, size, plaintext SHA-256
  and creation time are readable by anyone holding the package (`/files/inspect` shows them). The
  plaintext hash allows confirming a guess of a known or low-entropy file. Rename sensitive files
  before encrypting; do not use v1 when the existence of a specific file must stay secret.
- **Length is not hidden** (no padding).
- **Not a hybrid KEM.** Confidentiality rests on ML-KEM (plus AES-256 / HKDF-SHA-384); there is no
  classical X25519 component. A hybrid KEM would require a new `kem_id` / format version.
- **No forward secrecy beyond the per-package encapsulation:** compromise of the recipient's
  private key decrypts every package ever sent to it.
- **No streaming / chunking:** packages are bounded and processed in memory.
- **Server-side engine (ARCHITECTURE D3):** the LatticeZero API performs the operations, so
  plaintext and keys transit to it. This is a lab, not end-to-end encryption.
- **Side channels:** constant-time behaviour relies on OpenSSL / pyca implementations; error paths
  are uniform in content but not timing-equalised.
- `created_at` is a sender claim.

---

## 3. `.lzsig` — detached signature document (version 1)

UTF-8 JSON object (writers: 2-space indent, trailing newline; readers accept a UTF-8 BOM, reject
duplicate keys and documents larger than 256 KiB).

| Key | Type | Meaning |
|---|---|---|
| `format` | string | exactly `"latticezero-signature"` |
| `version` | integer | `1` |
| `algorithm` | string | one of the API signature enums (§3.1) |
| `signature_b64` | string | standard base64 (strict) of the signature, ≤ 64 KiB decoded |
| `message_sha256` | string | 64 lowercase hex, SHA-256 of the signed bytes (informational) |
| `message_size` | integer ≥ 0 | length of the signed bytes |
| `public_key_fingerprint` | string | 64 lowercase hex, SHA-256 of the signer's raw public key (same definition as the API `fingerprint`) |
| `file_name` | string, optional | sanitised name of the signed file (multipart signing only), ≤ 255 chars |
| `created_at` | string | ISO-8601 timestamp (writers: UTC `…Z`) |

No other keys are allowed. Violations → HTTP 400 `malformed_signature`.

### 3.1 What is signed

The signature is computed over the **raw message bytes** — the uploaded file bytes, or the UTF-8
encoding of the JSON `message` string. There is no pre-hashing and no wrapping structure.

| Algorithm | Scheme |
|---|---|
| ML-DSA-44/65/87 | FIPS 204 ML-DSA.Sign, *pure* (external interface), empty context string, hedged (randomised) signing |
| SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f} | FIPS 205 SLH-DSA.Sign, pure, empty context, randomised (`opt_rand` from the RNG) |
| RSA-PSS-3072 | RSASSA-PSS (RFC 8017), SHA-256, MGF1-SHA-256, salt length 32 |
| ECDSA-P256 | ECDSA over P-256 with SHA-256, DER-encoded `(r, s)` |
| Ed25519 | RFC 8032 Ed25519 (pure) |

Because the input is the raw message, signatures interoperate with standard tools, e.g.
`openssl pkeyutl -verify -rawin -pubin -inkey pub.pem -in doc -sigfile sig.bin` (ML-DSA, SLH-DSA,
Ed25519) or `openssl dgst -sha256 -verify pub.pem -signature sig.bin doc` (ECDSA; add
`-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32` for RSA-PSS). Verified with OpenSSL 3.5.9.

### 3.2 Verification

A signature is **valid** only if all of the following hold:

1. The cryptographic signature verifies over the provided bytes with the provided public key.
2. If a `.lzsig` document is supplied: its `algorithm` equals the public key's algorithm, its
   `public_key_fingerprint` equals the provided key's fingerprint, and `message_sha256` /
   `message_size` match the provided bytes.

The verifier always recomputes the hash; the stored hash only enables a precise reason ("document
modified or wrong file"). **Validity comes from the signature, never from the hash field.** An
invalid signature or inconsistent document returns HTTP 200 with `valid: false` and a `reason`;
malformed input returns 400.

### 3.3 Rationale and non-goals

- Only `signature_b64` is cryptographically protected. `file_name`, `created_at` and the other
  descriptive fields are unauthenticated claims and are checked only for consistency.
- No identity binding: a valid signature proves possession of the private key matching the supplied
  public key; whose key it is must be established out of band (no certificates or PKI in v1).
- No trusted timestamp; `created_at` is the signer's claim.
- No context strings or pre-hash variants (HashML-DSA / HashSLH-DSA) in v1.

---

## 4. Key encodings

Public keys: PEM SubjectPublicKeyInfo. Private keys: unencrypted PEM PKCS#8 (encrypted PKCS#8 is
rejected with `invalid_key`). Raw public keys and `fingerprint` values use the FIPS raw encodings
(RSA: PKCS#1 DER; ECDSA: uncompressed SEC1 point).

ML-KEM / ML-DSA private keys exist in several PKCS#8 forms (seed only, expanded key, or both).
pyca/cryptography writes and reads only the **seed** form; OpenSSL 3.5 reads all forms and writes
**seed + expanded** by default (`-provparam ml-kem.output_formats=seed-only` /
`ml-dsa.output_formats=seed-only` produces the seed form). The engine accepts all forms: keys pyca
cannot parse are loaded through the native OpenSSL EVP provider. Interoperability in both
directions is covered by `tests/crypto/test_interop.py`.

## 5. Conformance

`tests/crypto/test_kat.py` checks both providers against official NIST ACVP vectors (FIPS 203 keyGen,
encapsulation, decapsulation incl. implicit rejection and key checks; FIPS 204 keyGen, sigVer and
deterministic sigGen; FIPS 205 keyGen and sigVer). Sources and license: `tests/crypto/vectors/README.md`.
