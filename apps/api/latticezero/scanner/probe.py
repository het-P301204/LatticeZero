"""Scan orchestration: a fixed, low-impact set of TLS handshakes plus one ``HEAD /`` request.

Network work happens only in :func:`run_probes`; everything else here is a pure function of the probe
observations (deterministic, unit-tested, reused by the demo seeder over synthetic fixtures).

Probe plan (at most 9 handshakes, typically 7–8, one connection at a time, no retries):

1. ``hybrid-preferred``  browser-like offer, carries the HEAD request
2. ``classical-only``    classical ECDHE baseline (carries HEAD if #1 failed)
3. ``hybrid-x25519mlkem768``  only if #1 did not negotiate a hybrid group
4. ``hybrid-secp256r1mlkem768`` / 5. ``hybrid-secp384r1mlkem1024``  each extra hybrid group alone
6. ``tls13-support``     only if neither #1 nor #2 already negotiated TLS 1.3
7–9. ``tls12-support``, ``tls11-support``, ``tls10-support`` (the last two are labelled legacy checks)

If neither #1 nor #2 can open a TCP connection the scan stops there (``connection_failed``).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

import certifi

from ..config import get_settings
from ..jobs import JobCancelled, JobContext
from ..native import tls
from .ssrf import ResolvedTarget

CONNECT_ERRORS = frozenset({"connect_timeout", "connection_refused", "network_unreachable", "connect_error"})
CLEAN_REJECTIONS = frozenset({"tls_alert", "tls_error"})
LOCAL_ENGINE_ERRORS = frozenset({"engine_unavailable", "client_unsupported_group"})
HYBRID_KINDS = frozenset({"hybrid_pqc", "pqc"})
VERSION_KEYS = ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0")
CLASSICAL = ("X25519", "secp256r1", "secp384r1")
PQC_STATUSES = (
    "hybrid_confirmed",
    "classical_only",
    "hybrid_not_negotiated",
    "connection_failed",
    "inconclusive",
    "unsupported_test",
)
ONE_YEAR = 31_536_000


@dataclass(frozen=True)
class ProbeSpec:
    id: str
    label: str
    purpose: str
    groups: tuple[str, ...]
    key_shares: tuple[str, ...] | None = None
    min_version: str = "TLSv1.3"
    max_version: str = "TLSv1.3"
    legacy: bool = False


HYBRID_PREFERRED = ProbeSpec(
    "hybrid-preferred",
    "Hybrid-preferred offer (browser-like)",
    "Offers X25519MLKEM768 first with key shares for X25519MLKEM768 and X25519 (as current browsers do), "
    "plus P-256/P-384 fallbacks, over TLS 1.2–1.3. Shows what a post-quantum-capable client negotiates. "
    "The single HEAD / request is sent over this connection.",
    ("X25519MLKEM768", *CLASSICAL),
    ("X25519MLKEM768", "X25519"),
    "TLSv1.2",
    "TLSv1.3",
)
CLASSICAL_ONLY = ProbeSpec(
    "classical-only",
    "Classical-only offer",
    "Offers only classical ECDHE groups (X25519, P-256, P-384) over TLS 1.2–1.3: the baseline seen by "
    "clients without post-quantum support, and the comparison point for handshake size.",
    CLASSICAL,
    ("X25519",),
    "TLSv1.2",
    "TLSv1.3",
)
HYBRID_SINGLES = {
    "X25519MLKEM768": ProbeSpec(
        "hybrid-x25519mlkem768",
        "X25519MLKEM768 only",
        "Run only when the browser-like offer did not negotiate a hybrid group: offers X25519MLKEM768 "
        "alone (TLS 1.3) to separate 'not supported' (explicit rejection) from 'supported but not selected'.",
        ("X25519MLKEM768",),
    ),
    "SecP256r1MLKEM768": ProbeSpec(
        "hybrid-secp256r1mlkem768",
        "SecP256r1MLKEM768 only",
        "Offers the NIST P-256 + ML-KEM-768 hybrid alone (TLS 1.3) to test support for an additional "
        "hybrid group.",
        ("SecP256r1MLKEM768",),
    ),
    "SecP384r1MLKEM1024": ProbeSpec(
        "hybrid-secp384r1mlkem1024",
        "SecP384r1MLKEM1024 only",
        "Offers the NIST P-384 + ML-KEM-1024 hybrid alone (TLS 1.3); ML-KEM-1024 is the parameter set "
        "named by NSA CNSA 2.0.",
        ("SecP384r1MLKEM1024",),
    ),
}
VERSION_PROBES = {
    "TLSv1.3": ProbeSpec(
        "tls13-support",
        "TLS 1.3 support",
        "Run only if no earlier offer negotiated TLS 1.3: TLS 1.3 only, classical groups.",
        CLASSICAL,
        None,
        "TLSv1.3",
        "TLSv1.3",
    ),
    "TLSv1.2": ProbeSpec(
        "tls12-support",
        "TLS 1.2 support",
        "TLS 1.2 only with the client's default (AEAD-first) cipher preferences.",
        CLASSICAL,
        None,
        "TLSv1.2",
        "TLSv1.2",
    ),
    "TLSv1.1": ProbeSpec(
        "tls11-support",
        "TLS 1.1 support (legacy check)",
        "Legacy check: TLS 1.1 only. The client security level is lowered to 0 for this "
        "probe only so the deprecated protocol can be offered at all; it detects support "
        "and is not a recommended configuration.",
        CLASSICAL,
        None,
        "TLSv1.1",
        "TLSv1.1",
        legacy=True,
    ),
    "TLSv1.0": ProbeSpec(
        "tls10-support",
        "TLS 1.0 support (legacy check)",
        "Legacy check: TLS 1.0 only. The client security level is lowered to 0 for this "
        "probe only so the deprecated protocol can be offered at all; it detects support "
        "and is not a recommended configuration.",
        CLASSICAL,
        None,
        "TLSv1.0",
        "TLSv1.0",
        legacy=True,
    ),
}
ALL_SPECS = {
    s.id: s for s in (HYBRID_PREFERRED, CLASSICAL_ONLY, *HYBRID_SINGLES.values(), *VERSION_PROBES.values())
}


# --- network -------------------------------------------------------------------------------------
def run_probes(
    resolved: ResolvedTarget, ctx: JobContext | None = None
) -> tuple[list[dict], dict | None, list[str]]:
    """Run the probe plan against the pinned IP. Returns (probes, http, notes)."""
    s = get_settings()
    target = resolved.target
    deadline = ctx.deadline if ctx else time.monotonic() + s.scan_timeout_s
    probes: list[dict] = []
    notes: list[str] = []
    http: dict | None = None
    budget_exhausted = False

    def run(spec: ProbeSpec, head: bool = False) -> dict | None:
        nonlocal http, budget_exhausted
        if ctx is not None and ctx.cancelled:
            raise JobCancelled(ctx.job_id)
        if deadline - time.monotonic() < 1.0:
            budget_exhausted = True
            return None
        res = tls.probe(
            resolved.ip,
            target.port,
            host=target.host,
            sni=target.sni,
            groups=spec.groups,
            key_shares=spec.key_shares,
            min_version=spec.min_version,
            max_version=spec.max_version,
            ca_file=certifi.where(),
            verify_name=target.host,
            legacy=spec.legacy,
            connect_timeout=s.tls_connect_timeout_s,
            io_timeout=s.tls_io_timeout_s,
            deadline=deadline,
            http_head=head,
            http_host=target.host,
        )
        if head and res.http is not None:
            http = res.http
        probes.append(
            {"id": spec.id, "label": spec.label, "purpose": spec.purpose, "observation": res.observation}
        )
        return res.observation

    hp = run(HYBRID_PREFERRED, head=True)
    co = run(CLASSICAL_ONLY, head=http is None)
    if _conn_failed(hp) and _conn_failed(co):
        return probes, http, notes
    if not (hp and hp["ok"] and hp["group_kind"] in HYBRID_KINDS):
        run(HYBRID_SINGLES["X25519MLKEM768"])
    run(HYBRID_SINGLES["SecP256r1MLKEM768"])
    run(HYBRID_SINGLES["SecP384r1MLKEM1024"])
    if not any(o and o["ok"] and o["tls_version"] == "TLSv1.3" for o in (hp, co)):
        run(VERSION_PROBES["TLSv1.3"])
    for v in ("TLSv1.2", "TLSv1.1", "TLSv1.0"):
        run(VERSION_PROBES[v])
    if budget_exhausted:
        notes.append(
            f"The {s.scan_timeout_s:.0f} s scan time budget ran out; remaining probes were not run "
            "and their checks are reported as unknown."
        )
    return probes, http, notes


def _conn_failed(o: dict | None) -> bool:
    return o is None or o.get("error_code") in CONNECT_ERRORS


# --- pure analysis --------------------------------------------------------------------------------
def obs(probes: list[dict], probe_id: str) -> dict | None:
    for p in probes:
        if p["id"] == probe_id:
            return p["observation"]
    return None


def derive_pqc_status(probes: list[dict]) -> str:
    """Map observations to the ``pqc_status`` enum (docs/API.md).

    * ``unsupported_test``   the local engine could not offer the hybrid groups at all
    * ``hybrid_confirmed``   some probe negotiated a hybrid ML-KEM group (read via SSL_get0_group_name)
    * ``connection_failed``  neither the hybrid-preferred nor the classical offer could open TCP
    * ``classical_only``     a classical group was negotiated and every hybrid-only offer was explicitly
                             rejected by the server (TLS alert / no common group), or the server does
                             not speak TLS 1.3 (hybrid groups are TLS 1.3-only)
    * ``hybrid_not_negotiated``  hybrid was offered and a classical group was negotiated, but hybrid-only
                             offers did not end in an explicit rejection (e.g. timeouts/resets): hybrid
                             was not negotiated *under the tested conditions*; absence is not proven
    * ``inconclusive``       the server was reachable but the hybrid-preferred handshake did not complete
    """
    hp, co = obs(probes, HYBRID_PREFERRED.id), obs(probes, CLASSICAL_ONLY.id)
    if hp is None:
        return "inconclusive"
    if hp.get("error_code") in LOCAL_ENGINE_ERRORS:
        return "unsupported_test"
    if any(p["observation"]["ok"] and p["observation"]["group_kind"] in HYBRID_KINDS for p in probes):
        return "hybrid_confirmed"
    if _conn_failed(hp) and _conn_failed(co):
        return "connection_failed"
    if hp["ok"]:
        if hp.get("tls_version") != "TLSv1.3":
            return "classical_only"
        singles = [obs(probes, s.id) for s in HYBRID_SINGLES.values()]
        x = singles[0]
        ran = [o for o in singles if o is not None]
        if x is not None and all(o.get("error_code") in CLEAN_REJECTIONS for o in ran):
            return "classical_only"
        return "hybrid_not_negotiated"
    return "inconclusive"


def _version_status(probes: list[dict], version: str) -> str:
    spec = VERSION_PROBES[version]
    o = obs(probes, spec.id)
    if version == "TLSv1.3" and o is None:
        for pid in (HYBRID_PREFERRED.id, CLASSICAL_ONLY.id):
            p = obs(probes, pid)
            if p and p["ok"] and p["tls_version"] == "TLSv1.3":
                return "supported"
    if o is None:
        return "not_tested"
    if o["ok"]:
        return "supported" if _norm_version(o["tls_version"]) == version else "not_supported"
    code = o.get("error_code")
    # The server refused the ClientHello (alert, hang-up, or a reply in another version). A local
    # failure before any ClientHello left the client is an error, not evidence about the server.
    if code in ("tls_alert", "connection_closed") or (code == "tls_error" and (o.get("bytes_sent") or 0) > 0):
        return "not_supported"
    return "error"


def _norm_version(v: str | None) -> str | None:
    return "TLSv1.0" if v == "TLSv1" else v


def _hybrid_group_status(probes: list[dict], group: str) -> str:
    offered = [p["observation"] for p in probes if group in p["observation"].get("offered_groups", [])]
    if any(o["ok"] and o["group"] == group for o in offered):
        return "negotiated"
    if any(o["ok"] or o.get("error_code") in CLEAN_REJECTIONS for o in offered):
        return "not_negotiated"
    return "error"


def primary_observation(probes: list[dict]) -> dict | None:
    for pid in (HYBRID_PREFERRED.id, CLASSICAL_ONLY.id):
        o = obs(probes, pid)
        if o and o["ok"]:
            return o
    return next((p["observation"] for p in probes if p["observation"]["ok"]), None)


def summarize_tls(probes: list[dict]) -> dict[str, Any]:
    hp, co = obs(probes, HYBRID_PREFERRED.id), obs(probes, CLASSICAL_ONLY.id)
    primary = primary_observation(probes)
    return {
        "versions": {v: _version_status(probes, v) for v in VERSION_KEYS},
        "negotiated_group": (hp["group"] if hp and hp["ok"] else (primary or {}).get("group")),
        "classical_group": co["group"] if co and co["ok"] else None,
        "hybrid_groups": {g: _hybrid_group_status(probes, g) for g in HYBRID_SINGLES},
        "cipher_suite": (primary or {}).get("cipher_suite"),
        "certificate": (primary or {}).get("certificate"),
        "chain": (primary or {}).get("chain") or [],
        "verification": (primary or {}).get("verification"),
    }


def parse_hsts(value: str | None) -> dict[str, Any]:
    out = {"present": False, "max_age": None, "include_subdomains": False, "preload": False}
    if not value:
        return out
    out["present"] = True
    first = value.split(",")[0]  # several headers were joined with ", "; RFC 6797 §8.1: use the first
    for directive in first.split(";"):
        name, _, val = directive.strip().partition("=")
        name = name.strip().lower()
        val = val.strip().strip('"')
        if name == "max-age" and re.fullmatch(r"\d{1,12}", val):
            out["max_age"] = int(val)
        elif name == "includesubdomains":
            out["include_subdomains"] = True
        elif name == "preload":
            out["preload"] = True
    return out


def summarize_http(http: dict | None) -> dict[str, Any]:
    if http is None:
        return {
            "status": None,
            "headers": {},
            "hsts": parse_hsts(None),
            "error": "No HTTP request was made because no TLS connection was established",
        }
    headers = dict(http.get("headers") or {})
    return {
        "status": http.get("status"),
        "headers": headers,
        "hsts": parse_hsts(headers.get("strict-transport-security")),
        "error": http.get("error"),
    }


def http_observed(http: dict | None) -> bool:
    return bool(http) and http.get("status") is not None and not http.get("error")


def build_limitations(
    probes: list[dict],
    http: dict,
    *,
    ip: str | None,
    port: int,
    resolved_ips: list[str],
    pqc_status: str,
    notes: list[str] = (),
) -> list[str]:
    where = f"{ip}:{port}" if ip else f"port {port}"
    lim = [
        f"Public scans observe whatever answers at {where} — often a CDN, load balancer or reverse-proxy "
        "edge. Origin servers, internal services and back-end links are not observed.",
        f"Results reflect {len(probes)} specific client offers from this scanner's network location. Other "
        "clients, regions, SNI names or server-side experiments may negotiate differently.",
        "Hybrid key exchange protects session keys against future decryption; it does not make server "
        "authentication post-quantum. Certificates and signatures are assessed separately.",
        "Certificate trust is evaluated against the Mozilla root store (certifi); revocation (OCSP/CRL) "
        "and Certificate Transparency are not checked.",
        "Post-quantum readiness of data at rest, VPNs, internal PKI, code signing, key management and "
        "third-party dependencies cannot be observed externally.",
    ]
    if len(resolved_ips) > 1:
        lim.append(
            f"Only the pinned address {ip} was assessed; {len(resolved_ips) - 1} other resolved "
            "address(es) were not contacted and may be configured differently."
        )
    if any(ALL_SPECS.get(p["id"]) and ALL_SPECS[p["id"]].legacy for p in probes):
        lim.append(
            "TLS 1.0/1.1 checks lower the client security level for those probes only, to detect "
            "whether the server still accepts deprecated protocols."
        )
    if http.get("status") is not None and 300 <= http["status"] < 400:
        loc = http.get("headers", {}).get("location", "")
        lim.append(
            f"HEAD / returned a {http['status']} redirect{(' to ' + loc[:200]) if loc else ''}; "
            "redirects are not followed, so headers were observed on the redirect response only."
        )
    elif http.get("error"):
        lim.append(f"HTTP security headers could not be observed: {http['error']}.")
    else:
        lim.append("HTTP headers were observed on a single HEAD / request; other paths may differ.")
    failed = [
        p["id"]
        for p in probes
        if not p["observation"]["ok"] and p["observation"].get("error_code") not in CLEAN_REJECTIONS
    ]
    if failed and pqc_status != "connection_failed":
        lim.append(
            f"Some probes did not complete ({', '.join(failed)}); checks that depend on them are "
            "reported as unknown and excluded from the score (see coverage)."
        )
    if pqc_status == "connection_failed":
        hp = obs(probes, HYBRID_PREFERRED.id) or {}
        lim.append(f"No TLS connection could be established: {hp.get('error') or 'connection failed'}.")
    if pqc_status == "unsupported_test":
        lim.append(
            "The local TLS engine could not offer hybrid ML-KEM groups (OpenSSL >= 3.5 is "
            "required), so post-quantum key exchange was not tested."
        )
    lim.extend(notes)
    return lim


def analyze(
    probes: list[dict],
    http_raw: dict | None,
    *,
    ip: str | None,
    port: int,
    resolved_ips: list[str],
    notes: list[str] = (),
) -> dict[str, Any]:
    """Pure: probe observations → the persisted ``Scan.result`` (probes, tls, http, limitations)."""
    pqc_status = derive_pqc_status(probes)
    http = summarize_http(http_raw)
    return {
        "pqc_status": pqc_status,
        "probes": probes,
        "tls": summarize_tls(probes),
        "http": http,
        "limitations": build_limitations(
            probes,
            http,
            ip=ip,
            port=port,
            resolved_ips=resolved_ips,
            pqc_status=pqc_status,
            notes=list(notes),
        ),
    }
