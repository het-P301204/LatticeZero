# Security policy

LatticeZero is an educational and engineering tool for post-quantum cryptography. It has **not** been independently audited, and using FIPS-standardised algorithms does not make it FIPS-validated. Do not use it to protect production secrets.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's "Report a vulnerability" (Security → Advisories) on this repository. Do not open a public issue.

Include:
- affected component (web, API, native bindings, scanner, TLS lab, file formats) and version;
- reproduction steps or a proof of concept against your **own** local instance;
- impact as you understand it.

What to expect:
- acknowledgement within 5 working days;
- an initial assessment within 14 days;
- coordinated disclosure: we agree a publication date once a fix is available (default 90 days).

## Scope

In scope: cryptographic misuse in LatticeZero's own code (`.lzero`/`.lzsig` formats, KDF/AEAD usage, ctypes bindings), SSRF or network-boundary bypasses in the scanner, injection, path traversal, secret leakage (logs, responses, reports, database), resource-exhaustion bugs that bypass documented limits, incorrect security conclusions produced by the readiness model.

Out of scope: vulnerabilities in OpenSSL, pyca/cryptography or other dependencies (report upstream — but tell us if LatticeZero is affected), findings that require a `local`-mode instance to be exposed to an untrusted network (unsupported, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)), and denial of service through traffic volume alone.

## Safe harbour

Good-faith research on your own instance, following this policy, will not be pursued. Never scan or test third-party systems you are not authorised to assess — including through LatticeZero's website scanner.
