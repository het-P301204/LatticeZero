"""Readiness model v1: 100 points across six categories (35/20/20/10/10/5) — decision D7.

Each check is ``pass`` / ``partial`` / ``fail`` / ``unknown``. Unknown checks are excluded from both
``awarded`` and ``missing`` (unknown ≠ fail) and reduce ``coverage`` instead:

    score    = Σ awarded points over all checks            (0–100, evidence-based)
    coverage = 100 − Σ points of unknown checks             (% of the model that could be evaluated)

A category's ``awarded + missing + unknown == max_points``. Pure and deterministic. The score is a
custom engineering indicator of *externally observable* TLS configuration — never a statement that a
service is quantum-safe.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .findings import is_aead, is_forward_secret, symmetric_bits
from .probe import HYBRID_KINDS, HYBRID_PREFERRED, ONE_YEAR, VERSION_PROBES, http_observed, obs

MODEL_VERSION = "1"
# CA/Browser Forum Baseline Requirements: maximum validity of publicly trusted TLS certificates.
MAX_PUBLIC_LIFETIME_DAYS = 398
DISCLAIMER = (
    "Custom engineering assessment of externally observable TLS configuration. Not a NIST "
    "compliance score; does not imply quantum security."
)
BANDS = [
    (
        "early_stage",
        "Early-stage",
        0,
        24,
        "Little observable post-quantum preparation: classical-only key exchange and/or significant protocol "
        "or certificate hygiene gaps.",
    ),
    (
        "developing",
        "Developing",
        25,
        49,
        "Some modern TLS hygiene is in place, but post-quantum key exchange is absent or largely unverified.",
    ),
    (
        "transitioning",
        "Transitioning",
        50,
        74,
        "Solid TLS foundations; post-quantum key exchange is missing, partial, or several checks are "
        "unknown.",
    ),
    (
        "advanced_transition",
        "Advanced transition",
        75,
        89,
        "Hybrid post-quantum key exchange and modern TLS observed, with remaining gaps in agility, hardening "
        "or authentication.",
    ),
    (
        "high_observed_readiness",
        "High observed readiness",
        90,
        100,
        "Strong externally observable configuration including hybrid post-quantum key exchange. This does "
        "not "
        "mean the service is quantum-safe: authentication usually remains classical and internal systems "
        "are not assessed.",
    ),
]

Check = tuple[str, int, str]  # (status, awarded, detail)


@dataclass(frozen=True)
class CheckDef:
    id: str
    label: str
    points: int
    fn: Callable[[dict], Check]
    recommendation: str


def band_for(score: int) -> dict[str, Any]:
    for bid, label, lo, hi, desc in BANDS:
        if lo <= score <= hi:
            return {"id": bid, "label": label, "range": [lo, hi], "description": desc}
    raise ValueError(f"score out of range: {score}")


# --- check implementations (each returns (status, awarded, detail)) -------------------------------
def _unknown(why: str) -> Check:
    return ("unknown", 0, why)


def ke_hybrid(r: dict) -> Check:
    hp = obs(r["probes"], HYBRID_PREFERRED.id)
    if not hp or not hp["ok"]:
        return _unknown(
            f"The browser-like hybrid offer did not complete: {(hp or {}).get('error') or 'not run'}."
        )
    if hp["group_kind"] in HYBRID_KINDS:
        return ("pass", 25, f"Negotiated {hp['group']} ({hp['tls_version']}) for the browser-like offer.")
    return (
        "fail",
        0,
        f"Negotiated classical {hp['group'] or 'key exchange'} ({hp['tls_version']}) although "
        "X25519MLKEM768 was offered first.",
    )


def ke_more_groups(r: dict) -> Check:
    hg = (r.get("tls") or {}).get("hybrid_groups") or {}
    extra = {g: hg.get(g) for g in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024")}
    neg = [g for g, s in extra.items() if s == "negotiated"]
    known = [g for g, s in extra.items() if s in ("negotiated", "not_negotiated")]
    if not known:
        return _unknown("Additional hybrid group probes did not complete.")
    if len(neg) == 2:
        return ("pass", 5, "Both SecP256r1MLKEM768 and SecP384r1MLKEM1024 accepted.")
    if neg:
        return ("partial", 2, f"Accepted {neg[0]} only.")
    if len(known) < 2:
        return _unknown("One additional hybrid probe was rejected; the other did not complete.")
    return ("fail", 0, "Neither SecP256r1MLKEM768 nor SecP384r1MLKEM1024 accepted.")


def ke_forward_secrecy(r: dict) -> Check:
    done = [p for p in r["probes"] if p["observation"]["ok"]]
    if not done:
        return _unknown("No handshake completed.")
    bad = [p["id"] for p in done if not is_forward_secret(p["observation"])]
    if bad:
        return ("fail", 0, f"Static RSA key transport accepted in: {', '.join(bad)}.")
    return (
        "pass",
        5,
        f"All {len(done)} completed handshakes used ephemeral (EC)DHE or TLS 1.3 key exchange.",
    )


def _version_check(version: str, want: str, points: int) -> Callable[[dict], Check]:
    def fn(r: dict) -> Check:
        st = ((r.get("tls") or {}).get("versions") or {}).get(version, "not_tested")
        if st in ("error", "not_tested"):
            return _unknown(f"{version} probe did not give a definitive answer ({st}).")
        if st == want:
            return ("pass", points, f"{version} {st.replace('_', ' ')}.")
        return ("fail", 0, f"{version} {st.replace('_', ' ')}.")

    return fn


def ce_trusted(r: dict) -> Check:
    ver = (r.get("tls") or {}).get("verification")
    if not ver:
        return _unknown("No certificate observed.")
    if ver.get("trusted") is None:
        return _unknown(f"Chain not checked: {ver.get('message')}.")
    if ver.get("trusted"):
        return ("pass", 5, "Chain validates to a root in the Mozilla trust store.")
    return ("fail", 0, f"Chain validation failed: {ver.get('message')} (code {ver.get('code')}).")


def ce_hostname(r: dict) -> Check:
    ver = (r.get("tls") or {}).get("verification")
    if not ver:
        return _unknown("No certificate observed.")
    if ver.get("hostname_match"):
        return ("pass", 3, "Certificate SAN covers the scanned hostname.")
    return ("fail", 0, "Certificate SAN does not cover the scanned hostname.")


def ce_validity(r: dict) -> Check:
    cert = (r.get("tls") or {}).get("certificate")
    if not cert or cert.get("days_remaining") is None:
        return _unknown("No certificate observed.")
    d = cert["days_remaining"]
    if d >= 30:
        return ("pass", 4, f"Valid for {d} more days.")
    if d >= 0:
        return ("partial", 1, f"Valid but expires in {d} days.")
    return ("fail", 0, f"Expired {-d} days ago.")


def ce_key(r: dict) -> Check:
    cert = (r.get("tls") or {}).get("certificate")
    if not cert:
        return _unknown("No certificate observed.")
    alg, bits = cert.get("public_key_algorithm"), cert.get("public_key_bits")
    if cert.get("is_pqc") or alg in ("Ed25519", "Ed448"):
        return ("pass", 4, f"{alg} key.")
    if alg == "EC" and bits:
        return (
            ("pass", 4, f"EC {cert.get('curve') or bits} key.")
            if bits >= 256
            else ("fail", 0, f"EC key of {bits} bits.")
        )
    if alg in ("RSA", "RSA-PSS") and bits:
        if bits >= 3072:
            return ("pass", 4, f"RSA-{bits} key.")
        if bits >= 2048:
            return (
                "partial",
                2,
                f"RSA-{bits}: acceptable today, proposed for deprecation after 2030 (NIST IR 8547).",
            )
        return ("fail", 0, f"RSA-{bits} is below current minimums.")
    return _unknown(f"Key algorithm {alg} could not be rated.")


def ce_sig_hash(r: dict) -> Check:
    cert = (r.get("tls") or {}).get("certificate")
    if not cert:
        return _unknown("No certificate observed.")
    sig = (cert.get("signature_algorithm") or "").lower()
    if "sha1" in sig or "md5" in sig:
        return ("fail", 0, f"Signed with {cert.get('signature_algorithm')}.")
    return ("pass", 3, f"Signed with {cert.get('signature_algorithm')}.")


def sy_256(r: dict) -> Check:
    cipher = (r.get("tls") or {}).get("cipher_suite")
    if not cipher:
        return _unknown("No handshake completed.")
    bits = symmetric_bits(cipher)
    if bits == 256 and is_aead(cipher):
        return ("pass", 6, f"{cipher}.")
    if bits == 128 and is_aead(cipher):
        return ("partial", 3, f"{cipher} (128-bit key).")
    return ("fail", 0, f"{cipher} is not a 256-bit AEAD suite.")


def sy_tls12_aead(r: dict) -> Check:
    st = ((r.get("tls") or {}).get("versions") or {}).get("TLSv1.2", "not_tested")
    if st == "not_supported":
        return ("pass", 4, "TLS 1.2 not offered; only TLS 1.3 AEAD suites are available.")
    o = obs(r["probes"], VERSION_PROBES["TLSv1.2"].id)
    if st != "supported" or not o or not o.get("ok"):
        return _unknown(f"TLS 1.2 probe inconclusive ({st}).")
    if is_aead(o.get("cipher_suite")):
        return ("pass", 4, f"TLS 1.2 selected {o['cipher_suite']}.")
    return ("fail", 0, f"TLS 1.2 selected non-AEAD {o.get('cipher_suite')}.")


def ht_hsts(r: dict) -> Check:
    http = r.get("http") or {}
    if not http_observed(http):
        return _unknown(f"HTTP response not observed: {http.get('error') or 'no response'}.")
    hsts = http.get("hsts") or {}
    age = hsts.get("max_age")
    if hsts.get("present") and age and age >= ONE_YEAR:
        return ("pass", 3, f"HSTS max-age={age}.")
    if hsts.get("present") and age:
        return ("partial", 1, f"HSTS max-age={age} (< 1 year).")
    return ("fail", 0, "No valid Strict-Transport-Security header on HEAD /.")


def ht_subdomains(r: dict) -> Check:
    http = r.get("http") or {}
    if not http_observed(http):
        return _unknown("HTTP response not observed.")
    hsts = http.get("hsts") or {}
    if hsts.get("present") and hsts.get("max_age") and hsts.get("include_subdomains"):
        return ("pass", 1, "includeSubDomains set.")
    return ("fail", 0, "HSTS absent or without includeSubDomains.")


def ht_headers(r: dict) -> Check:
    http = r.get("http") or {}
    if not http_observed(http):
        return _unknown("HTTP response not observed.")
    h = http.get("headers") or {}
    have = [
        n
        for n, ok in (
            ("X-Content-Type-Options", "x-content-type-options" in h),
            ("CSP or X-Frame-Options", "content-security-policy" in h or "x-frame-options" in h),
        )
        if ok
    ]
    if len(have) == 2:
        return ("pass", 1, "X-Content-Type-Options and CSP/X-Frame-Options present.")
    if have:
        return ("fail", 0, f"Only {have[0]} present; both are needed for this point.")
    return ("fail", 0, "Neither X-Content-Type-Options nor CSP/X-Frame-Options present.")


def pa_leaf(r: dict) -> Check:
    cert = (r.get("tls") or {}).get("certificate")
    if not cert:
        return _unknown("No certificate observed.")
    if cert.get("is_pqc"):
        return ("pass", 3, f"Leaf key is {cert['public_key_algorithm']}.")
    return ("fail", 0, f"Leaf key is classical ({cert.get('public_key_algorithm')}).")


def pa_chain(r: dict) -> Check:
    tls = r.get("tls") or {}
    cert, chain = tls.get("certificate"), tls.get("chain") or []
    if not cert:
        return _unknown("No certificate observed.")
    sigs = [cert.get("signature_algorithm") or ""] + [c.get("signature_algorithm") or "" for c in chain[1:]]
    pq = [s for s in sigs if s.startswith(("ML-DSA", "SLH-DSA"))]
    if len(pq) == len(sigs):
        return ("pass", 2, f"Presented chain signed with {', '.join(sorted(set(sigs)))}.")
    return (
        "fail",
        0,
        f"Presented chain uses classical signatures ({', '.join(sorted(set(sigs) - set(pq)))}).",
    )


def cm_lifetime(r: dict) -> Check:
    cert = (r.get("tls") or {}).get("certificate")
    if not cert or not cert.get("not_before") or not cert.get("not_after"):
        return _unknown("No certificate observed.")
    nb, na = datetime.fromisoformat(cert["not_before"]), datetime.fromisoformat(cert["not_after"])
    days = (na - nb).days
    if days <= MAX_PUBLIC_LIFETIME_DAYS:
        return ("pass", 3, f"Issued for {days} days; short lifetimes usually mean automated issuance.")
    return (
        "fail",
        0,
        f"Issued for {days} days, longer than the {MAX_PUBLIC_LIFETIME_DAYS}-day maximum for publicly "
        "trusted TLS certificates.",
    )


def cm_chain(r: dict) -> Check:
    tls = r.get("tls") or {}
    cert, chain, ver = tls.get("certificate"), tls.get("chain") or [], tls.get("verification") or {}
    if not cert:
        return _unknown("No certificate observed.")
    if len(chain) >= 2:
        return ("pass", 3, f"Server presents {len(chain)} certificates (leaf plus issuing chain).")
    if ver and ver.get("trusted") is None:
        return _unknown(f"Chain not checked: {ver.get('message')}.")
    if ver.get("trusted"):
        return ("pass", 3, "Leaf is issued directly by a trusted root; no intermediates are needed.")
    return ("fail", 0, "Only the leaf certificate is presented and it does not validate on its own.")


CATEGORIES: list[dict[str, Any]] = [
    {
        "id": "key_establishment",
        "name": "Post-quantum or hybrid key establishment",
        "max_points": 35,
        "methodology": "Browser-like offer led by X25519MLKEM768 (key shares X25519MLKEM768 + X25519); each "
        "additional hybrid group offered alone; the negotiated group is read from OpenSSL "
        "(SSL_get0_group_name), never inferred from the cipher suite. Forward secrecy is checked "
        "on every completed handshake.",
        "checks": [
            CheckDef(
                "KE-01",
                "Hybrid ML-KEM group negotiated for a browser-like offer",
                25,
                ke_hybrid,
                "Enable X25519MLKEM768 (TLS 1.3) on the TLS terminator or CDN.",
            ),
            CheckDef(
                "KE-02",
                "Additional hybrid groups accepted (SecP256r1MLKEM768, SecP384r1MLKEM1024)",
                5,
                ke_more_groups,
                "Add NIST-curve hybrid groups for crypto-agility and CNSA 2.0 alignment.",
            ),
            CheckDef(
                "KE-03",
                "Forward-secret key exchange in all completed handshakes",
                5,
                ke_forward_secrecy,
                "Remove static-RSA key transport suites.",
            ),
        ],
    },
    {
        "id": "protocol",
        "name": "TLS protocol and configuration",
        "max_points": 20,
        "methodology": "Dedicated handshakes pinned to a single protocol version. TLS 1.0/1.1 probes lower "
        "the client security level only to detect acceptance.",
        "checks": [
            CheckDef(
                "PR-01",
                "TLS 1.3 supported",
                12,
                _version_check("TLSv1.3", "supported", 12),
                "Enable TLS 1.3 — required for hybrid ML-KEM groups.",
            ),
            CheckDef(
                "PR-02",
                "TLS 1.1 disabled",
                4,
                _version_check("TLSv1.1", "not_supported", 4),
                "Disable TLS 1.1 (RFC 8996).",
            ),
            CheckDef(
                "PR-03",
                "TLS 1.0 disabled",
                4,
                _version_check("TLSv1.0", "not_supported", 4),
                "Disable TLS 1.0 (RFC 8996).",
            ),
        ],
    },
    {
        "id": "authentication",
        "name": "Authentication and signature readiness",
        "max_points": 20,
        "methodology": "Leaf certificate and presented chain from the main handshake, verified against the "
        "Mozilla root store (certifi); hostname checked separately with X509_check_host. Post-quantum "
        "signatures (ML-DSA / SLH-DSA, FIPS 204/205) are scored here, separately from key exchange: "
        "hybrid key exchange does not make authentication post-quantum.",
        "checks": [
            CheckDef(
                "AU-01",
                "Chain validates to a publicly trusted root",
                5,
                ce_trusted,
                "Serve a complete chain from a publicly trusted CA.",
            ),
            CheckDef("AU-02", "Certificate matches the hostname", 3, ce_hostname, "Fix the certificate SAN."),
            CheckDef(
                "AU-03",
                "Public key strength (EC ≥ 256, RSA ≥ 3072, EdDSA or PQC)",
                4,
                ce_key,
                "Use ECDSA P-256/P-384 or RSA-3072+ keys.",
            ),
            CheckDef(
                "AU-04",
                "Certificate signature uses SHA-256 or stronger",
                3,
                ce_sig_hash,
                "Reissue with a SHA-256+ signature.",
            ),
            CheckDef(
                "AU-05",
                "Leaf certificate uses a post-quantum signature algorithm",
                3,
                pa_leaf,
                "Track ML-DSA certificate availability from your CA and in clients.",
            ),
            CheckDef(
                "AU-06",
                "Presented chain signed with post-quantum algorithms",
                2,
                pa_chain,
                "Plan a post-quantum PKI (ML-DSA issuing CAs) when the ecosystem supports it.",
            ),
        ],
    },
    {
        "id": "symmetric",
        "name": "Symmetric cryptographic configuration",
        "max_points": 10,
        "methodology": "Cipher suite of the main handshake (client prefers 256-bit AEAD) and of the TLS 1.2 "
        "probe.",
        "checks": [
            CheckDef(
                "SY-01",
                "256-bit AEAD cipher negotiated (AES-256-GCM / ChaCha20-Poly1305)",
                6,
                sy_256,
                "Prefer AES-256-GCM or ChaCha20-Poly1305.",
            ),
            CheckDef(
                "SY-02",
                "TLS 1.2 limited to AEAD cipher suites",
                4,
                sy_tls12_aead,
                "Remove CBC suites from TLS 1.2.",
            ),
        ],
    },
    {
        "id": "certificate",
        "name": "Certificate management indicators",
        "max_points": 10,
        "methodology": "Externally visible signs of certificate lifecycle management on the presented "
        "certificate: renewal headroom, issued lifetime (CA/Browser Forum maximum 398 days) and "
        "whether the server sends its issuing chain.",
        "checks": [
            CheckDef(
                "CM-01",
                "Certificate valid for at least 30 more days",
                4,
                ce_validity,
                "Automate certificate renewal (for example with ACME).",
            ),
            CheckDef(
                "CM-02",
                f"Certificate lifetime within {MAX_PUBLIC_LIFETIME_DAYS} days",
                3,
                cm_lifetime,
                "Issue shorter-lived certificates through automation.",
            ),
            CheckDef(
                "CM-03",
                "Server presents its issuing chain",
                3,
                cm_chain,
                "Configure the server to send intermediate certificates.",
            ),
        ],
    },
    {
        "id": "http",
        "name": "Supporting HTTPS security controls",
        "max_points": 5,
        "methodology": "One HEAD / request over the hybrid-preferred connection; redirects are not followed; "
        "response headers capped at 64 KiB.",
        "checks": [
            CheckDef(
                "HT-01",
                "HSTS enabled with max-age of at least one year",
                3,
                ht_hsts,
                "Send Strict-Transport-Security with max-age ≥ 31536000.",
            ),
            CheckDef("HT-02", "HSTS covers subdomains", 1, ht_subdomains, "Add includeSubDomains to HSTS."),
            CheckDef(
                "HT-03",
                "Baseline security headers (X-Content-Type-Options, CSP or X-Frame-Options)",
                1,
                ht_headers,
                "Add X-Content-Type-Options and CSP frame-ancestors.",
            ),
        ],
    },
]
assert sum(c["max_points"] for c in CATEGORIES) == 100
assert all(sum(d.points for d in c["checks"]) == c["max_points"] for c in CATEGORIES)


def _confidence(unknown: int, max_points: int) -> str:
    if unknown == 0:
        return "high"
    return "medium" if unknown < max_points / 2 else "low"


def assess(result: dict[str, Any]) -> dict[str, Any] | None:
    """Readiness for a scan result, or None when nothing could be evaluated (coverage 0)."""
    if not any(p["observation"]["ok"] for p in result.get("probes") or []):
        return None
    cats = []
    total = unknown_total = 0
    for cat in CATEGORIES:
        checks, evidence, unknowns, recs = [], [], [], []
        awarded = unknown = 0
        for d in cat["checks"]:
            status, pts, detail = d.fn(result)
            if status == "unknown":
                pts = 0
                unknown += d.points
                unknowns.append(f"{d.label}: {detail}")
            else:
                evidence.append(f"{d.id}: {detail}")
                if status != "pass":
                    recs.append(d.recommendation)
            assert 0 <= pts <= d.points
            awarded += pts
            checks.append(
                {
                    "id": d.id,
                    "label": d.label,
                    "points": d.points,
                    "awarded": pts,
                    "status": status,
                    "detail": detail,
                }
            )
        total += awarded
        unknown_total += unknown
        cats.append(
            {
                "id": cat["id"],
                "name": cat["name"],
                "max_points": cat["max_points"],
                "awarded": awarded,
                "missing": cat["max_points"] - awarded - unknown,
                "unknown": unknown,
                "confidence": _confidence(unknown, cat["max_points"]),
                "methodology": cat["methodology"],
                "evidence": evidence,
                "unknowns": unknowns,
                "recommendations": recs,
                "checks": checks,
            }
        )
    return {
        "score": total,
        "max_score": 100,
        "coverage": 100 - unknown_total,
        "band": band_for(total),
        "categories": cats,
        "disclaimer": DISCLAIMER,
    }
