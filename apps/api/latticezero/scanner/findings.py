"""Deterministic finding rules: ``Scan.result`` (see probe.analyze) → list of Finding dicts (docs/API.md).

Pure functions — same observations, same findings, same order. Positive observations (e.g. hybrid key
exchange negotiated) are reported as ``info`` so reports carry the evidence. Nothing here claims a site
is "quantum-safe": hybrid key exchange and post-quantum authentication are reported separately.
"""

from __future__ import annotations

from typing import Any

from .probe import (
    CLASSICAL_ONLY,
    CLEAN_REJECTIONS,
    CONNECT_ERRORS,
    HYBRID_KINDS,
    HYBRID_PREFERRED,
    ONE_YEAR,
    VERSION_PROBES,
    http_observed,
    obs,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def ref(label: str, url: str) -> dict[str, str]:
    return {"label": label, "url": url}


REFS = {
    "fips203": ref("NIST FIPS 203 — ML-KEM", "https://csrc.nist.gov/pubs/fips/203/final"),
    "fips204": ref("NIST FIPS 204 — ML-DSA", "https://csrc.nist.gov/pubs/fips/204/final"),
    "fips205": ref("NIST FIPS 205 — SLH-DSA", "https://csrc.nist.gov/pubs/fips/205/final"),
    "ir8547": ref(
        "NIST IR 8547 — Transition to Post-Quantum Cryptography Standards",
        "https://csrc.nist.gov/pubs/ir/8547/ipd",
    ),
    "ecdhe_mlkem": ref(
        "IETF draft-ietf-tls-ecdhe-mlkem — Hybrid ECDHE-MLKEM key agreement for TLS 1.3",
        "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
    ),
    "hybrid_design": ref(
        "IETF draft-ietf-tls-hybrid-design — Hybrid key exchange in TLS 1.3",
        "https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/",
    ),
    "rfc8446": ref("RFC 8446 — TLS 1.3", "https://www.rfc-editor.org/rfc/rfc8446"),
    "rfc8996": ref("RFC 8996 — Deprecating TLS 1.0 and TLS 1.1", "https://www.rfc-editor.org/rfc/rfc8996"),
    "rfc9325": ref(
        "RFC 9325 (BCP 195) — Recommendations for secure use of TLS", "https://www.rfc-editor.org/rfc/rfc9325"
    ),
    "sp800_52": ref(
        "NIST SP 800-52 Rev. 2 — TLS implementation guidelines",
        "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    ),
    "sp800_131a": ref(
        "NIST SP 800-131A Rev. 2 — Transitioning cryptographic algorithms and key lengths",
        "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
    ),
    "rfc6797": ref(
        "RFC 6797 — HTTP Strict Transport Security (HSTS)", "https://www.rfc-editor.org/rfc/rfc6797"
    ),
    "owasp_headers": ref(
        "OWASP HTTP Security Response Headers Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    ),
    "cab_br": ref(
        "CA/Browser Forum Baseline Requirements (TLS server certificates)",
        "https://cabforum.org/working-groups/server/baseline-requirements/requirements/",
    ),
    "cnsa2": ref(
        "NSA CNSA 2.0 algorithms advisory",
        "https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF",
    ),
}

HNDL = (
    "Traffic recorded today could be decrypted once a cryptographically relevant quantum computer "
    'exists ("harvest now, decrypt later"). Data with a long confidentiality lifetime is most exposed.'
)


def _finding(
    fid: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: list[tuple[str, Any]],
    business_impact: str,
    remediation: str,
    refs: list[str],
    confidence: str = "high",
) -> dict[str, Any]:
    return {
        "id": fid,
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "evidence": [{"label": k, "value": "—" if v is None else str(v)} for k, v in evidence],
        "business_impact": business_impact,
        "remediation": remediation,
        "references": [REFS[r] for r in refs],
        "confidence": confidence,
    }


def _ok(o: dict | None) -> bool:
    return bool(o) and bool(o.get("ok"))


def is_aead(cipher: str | None) -> bool:
    c = (cipher or "").upper()
    return any(t in c for t in ("GCM", "CHACHA20", "CCM"))


def is_forward_secret(o: dict) -> bool:
    if o.get("tls_version") == "TLSv1.3":
        return True
    c = (o.get("cipher_suite") or "").upper()
    return "ECDHE" in c or "_DHE_" in c or c.startswith("DHE")


def symmetric_bits(cipher: str | None) -> int | None:
    c = (cipher or "").upper()
    if "AES_256" in c or "AES256" in c or "CHACHA20" in c:
        return 256
    if "AES_128" in c or "AES128" in c:
        return 128
    return None


def evaluate(result: dict[str, Any]) -> list[dict[str, Any]]:
    """All findings for a scan result, sorted by severity then id."""
    probes = result.get("probes") or []
    tls = result.get("tls") or {}
    http = result.get("http") or {}
    status = result.get("pqc_status")
    out: list[dict] = []
    if status in ("connection_failed", "unsupported_test") or not any(p["observation"]["ok"] for p in probes):
        return out
    hp, co = obs(probes, HYBRID_PREFERRED.id), obs(probes, CLASSICAL_ONLY.id)
    offered = ", ".join((hp or {}).get("offered_groups", []))
    hybrid_ok = [
        p for p in probes if p["observation"]["ok"] and p["observation"]["group_kind"] in HYBRID_KINDS
    ]

    # --- key establishment ---
    if status == "hybrid_confirmed" and _ok(hp) and hp["group_kind"] in HYBRID_KINDS:
        out.append(
            _finding(
                "LZ-KEX-002",
                "Hybrid post-quantum key exchange negotiated",
                "info",
                "key_establishment",
                f"With a browser-like offer the server selected {hp['group']}, a hybrid of a classical ECDH "
                "group and ML-KEM (FIPS 203). Session keys would stay confidential unless both components "
                "are "
                "broken. This covers key establishment only, not authentication.",
                [
                    ("Negotiated group", hp["group"]),
                    ("Offered groups", offered),
                    ("TLS version", hp["tls_version"]),
                    ("Handshake bytes (sent/received)", f"{hp['bytes_sent']}/{hp['bytes_received']}"),
                ],
                "Recorded sessions are protected against future quantum decryption for clients that support "
                "this hybrid group.",
                "Keep the hybrid group enabled and first in the server's preference; monitor client support.",
                ["fips203", "ecdhe_mlkem", "ir8547"],
            )
        )
    elif status == "hybrid_confirmed":
        groups = ", ".join(sorted({p["observation"]["group"] for p in hybrid_ok}))
        out.append(
            _finding(
                "LZ-KEX-003",
                "Hybrid group supported but not selected for a browser-like offer",
                "medium",
                "key_establishment",
                f"The server negotiated {groups} when it was offered alone, but chose "
                f"{(hp or {}).get('group') or 'a classical group'} for the browser-like offer. Typical "
                "clients "
                "therefore still use classical-only key exchange.",
                [
                    ("Browser-like offer result", (hp or {}).get("group") or (hp or {}).get("error")),
                    ("Hybrid groups accepted alone", groups),
                ],
                HNDL,
                "Place the supported hybrid group(s) — ideally X25519MLKEM768, which browsers offer — ahead "
                "of "
                "classical groups in the server's group preference.",
                ["ecdhe_mlkem", "fips203", "ir8547"],
            )
        )
    elif status in ("classical_only", "hybrid_not_negotiated"):
        rejected = [
            p["observation"]["offered_groups"][0]
            for p in probes
            if p["id"].startswith("hybrid-")
            and p["id"] != HYBRID_PREFERRED.id
            and p["observation"].get("error_code") in CLEAN_REJECTIONS
        ]
        out.append(
            _finding(
                "LZ-KEX-001",
                "No hybrid post-quantum key exchange negotiated",
                "high",
                "key_establishment",
                "Hybrid ML-KEM groups were offered but the server negotiated classical key exchange only"
                + (
                    " (hybrid-only offers were explicitly rejected)."
                    if status == "classical_only"
                    else "; hybrid-only offers did not complete, so absence of support is not fully proven."
                ),
                [
                    ("Negotiated group", (hp or {}).get("group")),
                    ("Offered groups", offered),
                    ("TLS version", (hp or {}).get("tls_version")),
                    ("Hybrid-only offers rejected", ", ".join(rejected) or "none"),
                ],
                HNDL,
                "Enable X25519MLKEM768 on the TLS terminator (e.g. OpenSSL >= 3.5, BoringSSL/AWS-LC based "
                "stacks, "
                "or the CDN's post-quantum setting) while keeping X25519 as fallback; TLS 1.3 is required.",
                ["fips203", "ecdhe_mlkem", "hybrid_design", "ir8547"],
                "high" if status == "classical_only" else "medium",
            )
        )
    elif (
        status == "inconclusive"
        and _ok(co)
        and hp
        and not hp["ok"]
        and hp.get("error_code") not in CONNECT_ERRORS
    ):
        out.append(
            _finding(
                "LZ-KEX-005",
                "Hybrid ClientHello failed while a classical handshake succeeded",
                "medium",
                "key_establishment",
                "The larger ClientHello carrying an ML-KEM key share failed, but a classical offer "
                "succeeded. "
                "This can indicate post-quantum intolerance in the server or a middlebox (e.g. ClientHello "
                "split across packets).",
                [("Hybrid-preferred result", hp.get("error")), ("Classical-only group", co.get("group"))],
                "Post-quantum-capable clients may fail to connect or fall back, harming availability and "
                "delaying hybrid adoption.",
                "Test with `openssl s_client -groups X25519MLKEM768:X25519`; update TLS terminators, "
                "firewalls "
                "and load balancers that mishandle large or fragmented ClientHello messages.",
                ["ecdhe_mlkem", "rfc8446"],
                "medium",
            )
        )
    if hp and hp.get("ok") and hp.get("hello_retry"):
        out.append(
            _finding(
                "LZ-KEX-004",
                "Server requested a different key share (HelloRetryRequest)",
                "low",
                "key_establishment",
                f"The server answered the browser-like offer with a HelloRetryRequest and settled on "
                f"{hp.get('group')}, costing an extra round trip.",
                [("Negotiated group", hp.get("group")), ("Key shares sent", "X25519MLKEM768, X25519")],
                "Slightly slower connection setup for typical clients.",
                "Prefer groups that clients send key shares for (X25519MLKEM768, X25519).",
                ["rfc8446"],
            )
        )
    if (
        status == "hybrid_confirmed"
        and (tls.get("hybrid_groups") or {}).get("SecP384r1MLKEM1024") != "negotiated"
    ):
        out.append(
            _finding(
                "LZ-KEX-007",
                "No ML-KEM-1024 hybrid group observed",
                "info",
                "key_establishment",
                "SecP384r1MLKEM1024 was not negotiated when offered alone. ML-KEM-768 hybrids are "
                "appropriate for "
                "general use; ML-KEM-1024 is the parameter set named by NSA CNSA 2.0 for national security "
                "systems.",
                [("SecP384r1MLKEM1024", (tls.get("hybrid_groups") or {}).get("SecP384r1MLKEM1024"))],
                "Relevant only where CNSA 2.0 alignment is required.",
                "If CNSA 2.0 applies, plan support for SecP384r1MLKEM1024 alongside X25519MLKEM768.",
                ["cnsa2", "fips203"],
                "medium",
            )
        )
    non_fs = [p for p in probes if p["observation"]["ok"] and not is_forward_secret(p["observation"])]
    if non_fs:
        out.append(
            _finding(
                "LZ-KEX-006",
                "Key exchange without forward secrecy accepted",
                "high",
                "key_establishment",
                "At least one handshake completed with static RSA key transport (no ephemeral ECDHE/DHE). "
                "Compromise of the server key — classically or by a future quantum computer — exposes every "
                "recorded session that used it.",
                [
                    (p["id"], f"{p['observation']['tls_version']} {p['observation']['cipher_suite']}")
                    for p in non_fs
                ],
                HNDL + " Without forward secrecy a single key compromise unlocks all such sessions.",
                "Remove TLS_RSA_* (non-ECDHE) cipher suites; require ECDHE key exchange for TLS 1.2.",
                ["rfc9325", "sp800_52"],
            )
        )

    # --- protocol ---
    versions = tls.get("versions") or {}
    if versions.get("TLSv1.3") == "not_supported":
        out.append(
            _finding(
                "LZ-PROTO-001",
                "TLS 1.3 not supported",
                "high",
                "protocol",
                "The server did not negotiate TLS 1.3. Hybrid ML-KEM key exchange groups are defined for TLS "
                "1.3 "
                "only, so post-quantum key establishment is impossible on this endpoint today.",
                [("TLS 1.3", versions.get("TLSv1.3")), ("TLS 1.2", versions.get("TLSv1.2"))],
                "Blocks any post-quantum key exchange and forgoes TLS 1.3's security and latency "
                "improvements.",
                "Enable TLS 1.3 on the TLS terminator (and upstream load balancers/CDN).",
                ["rfc8446", "sp800_52", "ecdhe_mlkem"],
            )
        )
    for v, fid in (("TLSv1.0", "LZ-PROTO-002"), ("TLSv1.1", "LZ-PROTO-003")):
        if versions.get(v) == "supported":
            o = obs(probes, VERSION_PROBES[v].id) or {}
            out.append(
                _finding(
                    fid,
                    f"{v.replace('v', ' ')} accepted",
                    "medium",
                    "protocol",
                    f"The server completed a {v} handshake. {v} is deprecated (RFC 8996) and lacks modern "
                    "AEAD-only cipher suites and downgrade protections.",
                    [(f"{v} cipher suite", o.get("cipher_suite")), ("Probe", VERSION_PROBES[v].id)],
                    "Weak legacy clients are still served; compliance regimes (e.g. PCI DSS) disallow it.",
                    f"Disable {v} (set the minimum protocol to TLS 1.2, preferably TLS 1.3).",
                    ["rfc8996", "sp800_52"],
                )
            )
    if versions.get("TLSv1.2") == "supported" and versions.get("TLSv1.3") == "supported":
        out.append(
            _finding(
                "LZ-PROTO-004",
                "TLS 1.2 still enabled",
                "info",
                "protocol",
                "TLS 1.2 remains available for older clients. Those clients can never use hybrid ML-KEM key "
                "exchange, which requires TLS 1.3.",
                [("TLS 1.2", "supported"), ("TLS 1.3", "supported")],
                "TLS 1.2 sessions remain classical-only.",
                "Track the share of TLS 1.2 clients and plan to retire TLS 1.2 where client populations "
                "allow.",
                ["rfc8446", "sp800_52"],
            )
        )

    # --- symmetric ---
    cipher = tls.get("cipher_suite")
    if cipher and symmetric_bits(cipher) == 128:
        out.append(
            _finding(
                "LZ-SYM-001",
                "128-bit symmetric cipher negotiated",
                "low",
                "symmetric",
                f"The main handshake negotiated {cipher} although the client preferred 256-bit ciphers. "
                "AES-128 "
                "is still considered adequate, but CNSA 2.0 requires AES-256 and 256-bit keys keep a larger "
                "margin against Grover-style quantum search.",
                [("Cipher suite", cipher)],
                "Low; relevant where CNSA 2.0 or long-term margins are required.",
                "Prefer TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 in the server cipher order.",
                ["cnsa2", "sp800_52"],
                "medium",
            )
        )
    t12 = obs(probes, VERSION_PROBES["TLSv1.2"].id)
    if t12 and t12.get("ok") and not is_aead(t12.get("cipher_suite")):
        out.append(
            _finding(
                "LZ-SYM-002",
                "Non-AEAD (CBC) cipher suite selected for TLS 1.2",
                "medium",
                "symmetric",
                "Although the client preferred AEAD suites, the server chose a CBC-mode suite for TLS 1.2.",
                [("TLS 1.2 cipher suite", t12.get("cipher_suite"))],
                "CBC-mode TLS has a history of padding-oracle and timing attacks.",
                "Order AEAD suites (AES-GCM, ChaCha20-Poly1305) first and remove CBC suites from TLS 1.2.",
                ["rfc9325", "sp800_52"],
            )
        )

    # --- certificate ---
    cert = tls.get("certificate")
    ver = tls.get("verification") or {}
    if cert:
        days = cert.get("days_remaining")
        if days is not None and days < 0:
            out.append(
                _finding(
                    "LZ-CERT-003",
                    "Certificate expired",
                    "high",
                    "certificate",
                    f"The leaf certificate expired {-days} day(s) ago.",
                    [("Not after", cert.get("not_after")), ("Verification", ver.get("message"))],
                    "Browsers block the site; users are trained to click through warnings.",
                    "Renew the certificate and automate renewal (e.g. ACME).",
                    ["cab_br"],
                )
            )
        elif ver and ver.get("trusted") is False:
            out.append(
                _finding(
                    "LZ-CERT-001",
                    "Certificate chain not trusted",
                    "high",
                    "authentication",
                    "The presented chain did not validate to a root in the Mozilla trust store.",
                    [
                        ("Verification code", ver.get("code")),
                        ("Message", ver.get("message")),
                        ("Issuer", cert.get("issuer")),
                    ],
                    "Clients reject the connection or users are exposed to interception warnings.",
                    "Serve the complete chain (leaf + intermediates) issued by a publicly trusted CA.",
                    ["cab_br"],
                )
            )
        if ver and not ver.get("hostname_match"):
            out.append(
                _finding(
                    "LZ-CERT-002",
                    "Certificate does not match the hostname",
                    "high",
                    "authentication",
                    "The leaf certificate's subjectAltName does not cover the scanned hostname.",
                    [("SAN", ", ".join(cert.get("san") or [])[:500]), ("Subject", cert.get("subject"))],
                    "Clients reject the connection; possible misrouting or misconfiguration.",
                    "Issue a certificate whose SAN covers the hostname.",
                    ["cab_br", "rfc9325"],
                )
            )
        if days is not None and 0 <= days < 30:
            out.append(
                _finding(
                    "LZ-CERT-004",
                    "Certificate expires within 30 days",
                    "low",
                    "certificate",
                    f"The leaf certificate expires in {days} day(s).",
                    [("Not after", cert.get("not_after"))],
                    "Outage risk if renewal fails.",
                    "Confirm automated renewal is working.",
                    ["cab_br"],
                    "high",
                )
            )
        alg, bits = cert.get("public_key_algorithm"), cert.get("public_key_bits")
        if alg in ("RSA", "RSA-PSS") and bits and bits < 3072:
            sev = "high" if bits < 2048 else "low"
            out.append(
                _finding(
                    "LZ-CERT-005",
                    f"RSA-{bits} certificate key",
                    sev,
                    "authentication",
                    f"The leaf key is RSA-{bits}. NIST IR 8547 proposes deprecating 112-bit-security "
                    "algorithms "
                    "such as RSA-2048 after 2030; RSA of any size is quantum-vulnerable.",
                    [
                        ("Public key", f"{alg} {bits}"),
                        ("Signature algorithm", cert.get("signature_algorithm")),
                    ],
                    "Shorter remaining lifetime for the key size; migration work will be needed regardless.",
                    "Use ECDSA P-256/P-384 (or RSA-3072+) now; plan for ML-DSA certificates when CAs offer "
                    "them.",
                    ["ir8547", "sp800_131a"],
                )
            )
        sig = (cert.get("signature_algorithm") or "").lower()
        if "sha1" in sig or "md5" in sig:
            out.append(
                _finding(
                    "LZ-CERT-006",
                    "Weak certificate signature hash",
                    "high",
                    "authentication",
                    f"The certificate is signed with {cert.get('signature_algorithm')}.",
                    [("Signature algorithm", cert.get("signature_algorithm"))],
                    "Collision attacks against SHA-1/MD5 enable certificate forgery.",
                    "Reissue the certificate with SHA-256 or stronger.",
                    ["cab_br", "sp800_131a"],
                )
            )
        # --- authentication (post-quantum) ---
        chain_sigs = [c.get("signature_algorithm") or "" for c in (tls.get("chain") or [])]
        if cert.get("is_pqc"):
            out.append(
                _finding(
                    "LZ-AUTH-002",
                    "Post-quantum certificate observed",
                    "info",
                    "authentication",
                    f"The server authenticated with a {alg} certificate (FIPS 204/205).",
                    [
                        ("Public key", alg),
                        ("Peer signature", (hp or co or {}).get("peer_signature_algorithm")),
                        ("Chain signature algorithms", ", ".join(chain_sigs)),
                    ],
                    "Server authentication would resist forgery by a quantum adversary, provided the whole "
                    "chain is post-quantum.",
                    "Keep classical fallbacks for clients that cannot validate ML-DSA certificates.",
                    ["fips204", "fips205"],
                )
            )
        else:
            out.append(
                _finding(
                    "LZ-AUTH-001",
                    "Server authentication relies on quantum-vulnerable signatures",
                    "low",
                    "authentication",
                    f"The certificate key is {alg}{f' {bits}' if bits else ''} and the handshake signature "
                    "is "
                    f"{(hp if _ok(hp) else co or {}).get('peer_signature_algorithm') or 'classical'}. A "
                    "cryptographically relevant quantum computer could forge these signatures. This is the "
                    "normal state of the public Web PKI today; hybrid key exchange does not change it.",
                    [
                        ("Public key", f"{alg} {bits or ''}".strip()),
                        ("Signature algorithm", cert.get("signature_algorithm")),
                        ("Peer signature", (hp if _ok(hp) else co or {}).get("peer_signature_algorithm")),
                    ],
                    "Not exploitable before quantum computers exist (authentication is not retroactively "
                    "breakable), but certificate and PKI migration has long lead times.",
                    "Track ML-DSA certificate support at your CA and in clients; inventory signing keys and "
                    "plan "
                    "crypto-agile certificate automation.",
                    ["fips204", "ir8547", "cab_br"],
                )
            )

    # --- http ---
    if http_observed(http):
        hsts = http.get("hsts") or {}
        hdrs = http.get("headers") or {}
        if not hsts.get("present") or not hsts.get("max_age"):
            out.append(
                _finding(
                    "LZ-HTTP-001",
                    "HSTS not enabled",
                    "medium",
                    "http",
                    "The HEAD / response carried no valid Strict-Transport-Security header.",
                    [
                        ("HTTP status", http.get("status")),
                        ("Strict-Transport-Security", hdrs.get("strict-transport-security")),
                    ],
                    "Users can be downgraded to plaintext HTTP by an active network attacker (SSL "
                    "stripping).",
                    "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS "
                    "responses.",
                    ["rfc6797", "owasp_headers"],
                )
            )
        else:
            if hsts["max_age"] < ONE_YEAR:
                out.append(
                    _finding(
                        "LZ-HTTP-002",
                        "HSTS max-age below one year",
                        "low",
                        "http",
                        f"HSTS max-age is {hsts['max_age']} s (< 31536000 s).",
                        [("Strict-Transport-Security", hdrs.get("strict-transport-security"))],
                        "Shorter protection window after the last visit.",
                        "Raise max-age to at least 31536000 (one year).",
                        ["rfc6797", "owasp_headers"],
                    )
                )
            if not hsts.get("include_subdomains"):
                out.append(
                    _finding(
                        "LZ-HTTP-003",
                        "HSTS does not include subdomains",
                        "info",
                        "http",
                        "The HSTS policy omits includeSubDomains.",
                        [("Strict-Transport-Security", hdrs.get("strict-transport-security"))],
                        "Subdomains remain open to SSL stripping.",
                        "Add includeSubDomains once all subdomains serve HTTPS.",
                        ["rfc6797"],
                    )
                )
        missing = []
        if "x-content-type-options" not in hdrs:
            missing.append("X-Content-Type-Options")
        if "content-security-policy" not in hdrs and "x-frame-options" not in hdrs:
            missing.append("Content-Security-Policy / X-Frame-Options")
        if missing:
            out.append(
                _finding(
                    "LZ-HTTP-004",
                    "Common security headers missing",
                    "low",
                    "http",
                    f"The HEAD / response lacked: {', '.join(missing)}.",
                    [("HTTP status", http.get("status")), ("Missing", ", ".join(missing))],
                    "Reduced browser-side defence against MIME sniffing and clickjacking.",
                    "Add X-Content-Type-Options: nosniff and a Content-Security-Policy with frame-ancestors.",
                    ["owasp_headers"],
                    "medium",
                )
            )

    out.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    return out
