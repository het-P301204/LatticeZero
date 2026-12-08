"""Six-stage migration roadmap derived from a scan's findings and observations (pure + DB helper).

Every recommendation is either tied to a finding (``finding_id``) or quotes values that were actually
observed (discovery / validation). Recommendations never assert anything about infrastructure the
scanner cannot see — they ask the owner to verify it.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..models import Scan
from .findings import REFS
from .probe import HYBRID_PREFERRED, obs, primary_observation

STAGES = [
    (
        1,
        "discovery",
        "Discovery and inventory",
        "Record what was observed and identify where TLS terminates for this service.",
    ),
    (
        2,
        "prioritisation",
        "Risk prioritisation",
        "Rank exposure by data sensitivity and confidentiality lifetime (harvest-now-decrypt-later).",
    ),
    (
        3,
        "preparation",
        "Preparation",
        "Fix prerequisites: TLS 1.3, modern cipher suites, healthy certificates, hybrid-capable TLS stacks.",
    ),
    (
        4,
        "pilot",
        "Pilot",
        "Enable hybrid ML-KEM key exchange for a controlled share of traffic with classical fallback.",
    ),
    (
        5,
        "production",
        "Production rollout",
        "Roll hybrid key exchange and hardening out to all traffic and endpoints.",
    ),
    (
        6,
        "validation",
        "Validation and monitoring",
        "Independently verify the negotiated groups and keep monitoring for regressions.",
    ),
]
_PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _connect_args(host: str, port: int) -> str:
    """s_client target: IPv6 literals need brackets, and SNI is only sent for host names."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return f"-connect {host}:{port} -servername {host}"
    return f"-connect [{ip}]:{port}" if ip.version == 6 else f"-connect {ip}:{port}"


def _openssl_check(host: str, port: int, groups: str = "X25519MLKEM768") -> str:
    return (
        f"openssl s_client {_connect_args(host, port)} -groups {groups} -brief </dev/null"
        f"  # expect: Negotiated TLS1.3 group: {groups.split(':')[0]}"
    )


R = dict[str, Any]
Ctx = dict[str, Any]


def _r(
    stage: int,
    title: str,
    description: str,
    technical_impact: str,
    priority: str,
    action: str,
    dependencies: list[str],
    compatibility: str,
    complexity: str,
    verification: str,
    refs: list[str],
) -> tuple[int, R]:
    return stage, {
        "title": title,
        "description": description,
        "technical_impact": technical_impact,
        "priority": priority,
        "action": action,
        "dependencies": dependencies,
        "compatibility": compatibility,
        "complexity": complexity,
        "verification": verification,
        "references": [REFS[k] for k in refs],
    }


def _kex001(c: Ctx, f: R) -> list[tuple[int, R]]:
    return [
        _r(
            2,
            f"Prioritise {c['host']} for hybrid key exchange",
            f"{c['host']} negotiated classical {c['group'] or 'key exchange'} only. Rank it by how long the "
            "data it carries must stay confidential.",
            "Sessions recorded now remain decryptable by a future quantum adversary.",
            "high",
            "Classify the data served by this endpoint and set a target date for hybrid key exchange.",
            [],
            "No technical change.",
            "low",
            "Decision recorded in your migration plan.",
            ["ir8547"],
        ),
        _r(
            3,
            "Upgrade the TLS terminator to a hybrid-capable stack",
            "Hybrid groups need TLS 1.3 and a TLS library with ML-KEM (e.g. OpenSSL >= 3.5, BoringSSL, "
            "AWS-LC) or a CDN/load balancer that offers post-quantum key exchange.",
            "Prerequisite for any post-quantum key exchange on this endpoint.",
            "high",
            "Identify the component that terminates TLS for this host and upgrade or reconfigure it.",
            ["TLS 1.3 enabled"],
            "No client impact until hybrid groups are enabled.",
            "medium",
            "Component version supports X25519MLKEM768.",
            ["fips203", "ecdhe_mlkem"],
        ),
        _r(
            4,
            "Pilot X25519MLKEM768 with classical fallback",
            "Enable X25519MLKEM768 ahead of X25519 for a subset of traffic and monitor handshake failures.",
            "Adds roughly 1.1 KB to the ClientHello and 1.1 KB to the ServerHello; clients without support "
            "keep using X25519.",
            "high",
            "Configure the group list as X25519MLKEM768:X25519:secp256r1 on the pilot terminator.",
            ["Hybrid-capable TLS stack"],
            "Clients that do not offer hybrid groups fall back to X25519.",
            "medium",
            _openssl_check(c["host"], c["port"]),
            ["ecdhe_mlkem", "hybrid_design"],
        ),
        _r(
            5,
            "Enable hybrid key exchange for all TLS 1.3 traffic",
            "After a clean pilot, make X25519MLKEM768 the preferred group on every terminator serving "
            f"{c['host']}.",
            "Protects recorded sessions of all hybrid-capable clients.",
            "high",
            "Roll the pilot configuration out everywhere; keep X25519 as fallback.",
            ["Successful pilot"],
            "Watch for middleboxes that mishandle larger ClientHello messages.",
            "medium",
            f"Re-scan {c['host']}: pqc_status should be hybrid_confirmed.",
            ["ecdhe_mlkem", "ir8547"],
        ),
    ]


def _single(
    stage: int,
    title: str,
    impact: str,
    action: str,
    complexity: str = "low",
    deps: list[str] | None = None,
    compat: str = "No impact on modern clients.",
    verification: str | None = None,
    refs: list[str] | None = None,
) -> Callable[[Ctx, R], list]:
    def fn(c: Ctx, f: R) -> list[tuple[int, R]]:
        desc = f"{f['title']}: {f['description']}"
        prio = {"critical": "critical", "high": "high", "medium": "medium"}.get(f["severity"], "low")
        ver = (
            verification.format(**c)
            if verification
            else f"Re-scan {c['host']} and confirm {f['id']} is gone."
        )
        return [
            _r(
                stage,
                title.format(**c),
                desc,
                impact,
                prio,
                action.format(**c),
                deps or [],
                compat,
                complexity,
                ver,
                refs or [r for r in REFS if REFS[r] in f["references"]],
            )
        ]

    return fn


RULES: dict[str, Callable[[Ctx, R], list[tuple[int, R]]]] = {
    "LZ-KEX-001": _kex001,
    "LZ-KEX-002": _single(
        6,
        "Monitor hybrid negotiation on {host}",
        "Detects regressions (e.g. a configuration push that drops the hybrid group).",
        "Schedule periodic scans and alert if the negotiated group stops being {group}.",
        verification="{check}",
    ),
    "LZ-KEX-003": _single(
        4,
        "Prefer the hybrid group in the server's group order",
        "Typical clients would then negotiate hybrid key exchange instead of classical.",
        "Move X25519MLKEM768 (and the other supported hybrids) ahead of classical groups.",
        verification="{check}",
    ),
    "LZ-KEX-004": _single(
        5,
        "Align key-share preferences to avoid HelloRetryRequest",
        "Removes an extra round trip for common clients.",
        "Prefer groups clients send key shares for (X25519MLKEM768, X25519).",
    ),
    "LZ-KEX-005": _single(
        4,
        "Fix post-quantum ClientHello intolerance",
        "Hybrid-capable clients may fail or fall back on this endpoint.",
        "Test with `openssl s_client -groups X25519MLKEM768:X25519` and update the TLS "
        "terminator or middleboxes that reject large/fragmented ClientHello messages.",
        "medium",
        verification="{check}",
    ),
    "LZ-KEX-006": _single(
        3,
        "Remove static RSA key transport",
        "Restores forward secrecy for every session.",
        "Remove TLS_RSA_* suites; require ECDHE for TLS 1.2.",
        compat="Very old clients without ECDHE support lose access.",
    ),
    "LZ-KEX-007": _single(
        5,
        "Evaluate SecP384r1MLKEM1024 for CNSA 2.0 alignment",
        "Only relevant where CNSA 2.0 applies.",
        "If required, enable SecP384r1MLKEM1024 alongside X25519MLKEM768.",
        "medium",
        verification="{check1024}",
    ),
    "LZ-PROTO-001": _single(
        3,
        "Enable TLS 1.3",
        "Hybrid ML-KEM groups are only defined for TLS 1.3.",
        "Enable TLS 1.3 on the terminator and any load balancer/CDN in front of it.",
        "medium",
        verification="openssl s_client {connect} -tls1_3 -brief </dev/null",
    ),
    "LZ-PROTO-002": _single(
        3,
        "Disable TLS 1.0",
        "Removes a deprecated protocol (RFC 8996).",
        "Set the minimum protocol version to TLS 1.2 or higher.",
        compat="Clients that only speak TLS 1.0 (very old systems) lose access.",
        verification="openssl s_client {connect} "
        "-tls1 -cipher DEFAULT@SECLEVEL=0 </dev/null  # expect a handshake failure",
    ),
    "LZ-PROTO-003": _single(
        3,
        "Disable TLS 1.1",
        "Removes a deprecated protocol (RFC 8996).",
        "Set the minimum protocol version to TLS 1.2 or higher.",
        compat="Clients that only speak TLS 1.1 lose access.",
        verification="openssl s_client {connect} "
        "-tls1_1 -cipher DEFAULT@SECLEVEL=0 </dev/null  # expect a handshake failure",
    ),
    "LZ-PROTO-004": _single(
        2,
        "Measure the remaining TLS 1.2 client share",
        "TLS 1.2 sessions can never use hybrid key exchange.",
        "Use server logs to measure TLS 1.2 usage and set a retirement target.",
    ),
    "LZ-SYM-001": _single(
        5,
        "Prefer 256-bit AEAD cipher suites",
        "Larger symmetric margin; required by CNSA 2.0.",
        "Order TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 first.",
    ),
    "LZ-SYM-002": _single(
        3,
        "Remove CBC cipher suites from TLS 1.2",
        "Eliminates CBC padding-oracle classes of attack.",
        "Allow only ECDHE with AES-GCM or ChaCha20-Poly1305 for TLS 1.2.",
        compat="Some very old clients lose access.",
    ),
    "LZ-CERT-001": _single(
        3,
        "Serve a publicly trusted certificate chain",
        "Clients currently fail validation.",
        "Install the full chain from a publicly trusted CA.",
        "low",
    ),
    "LZ-CERT-002": _single(
        3,
        "Issue a certificate that covers {host}",
        "Clients currently reject the name.",
        "Reissue with a SAN for {host}.",
    ),
    "LZ-CERT-003": _single(
        3,
        "Renew the expired certificate",
        "Clients currently reject the certificate.",
        "Renew now and automate renewal (ACME).",
    ),
    "LZ-CERT-004": _single(
        3,
        "Verify certificate renewal automation",
        "Avoids an expiry outage.",
        "Confirm the renewal job and alerting work before the certificate expires.",
    ),
    "LZ-CERT-005": _single(
        5,
        "Move off short RSA keys",
        "Extends the classical lifetime of the key.",
        "Reissue with ECDSA P-256/P-384 (or RSA-3072+) and keep the process automated so "
        "a later switch to ML-DSA is routine.",
        "medium",
    ),
    "LZ-CERT-006": _single(
        3,
        "Reissue with a SHA-256+ signature",
        "Removes collision-based forgery risk.",
        "Reissue the certificate from a CA using SHA-256 or stronger.",
    ),
    "LZ-AUTH-001": _single(
        2,
        "Plan post-quantum authentication",
        "Certificates and signing keys need their own migration path; hybrid key exchange "
        "does not cover them.",
        "Inventory certificate and signing-key dependencies for {host}, ask your CA about "
        "ML-DSA roadmaps, and make certificate issuance fully automated (crypto-agility).",
        "medium",
        compat="No change today; ML-DSA certificates are not yet broadly accepted by browsers.",
        verification="Inventory and CA roadmap documented.",
    ),
    "LZ-AUTH-002": _single(
        6,
        "Validate client compatibility with the ML-DSA certificate",
        "Clients without ML-DSA support cannot authenticate the server.",
        "Test target clients; keep a classical certificate for clients that need it.",
        "medium",
        verification="{check}",
    ),
    "LZ-HTTP-001": _single(
        5,
        "Enable HSTS",
        "Prevents protocol downgrade to plaintext HTTP.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        compat="Make sure every subdomain serves HTTPS before adding includeSubDomains.",
        verification="curl -sI https://{host}/ | grep -i strict-transport-security",
    ),
    "LZ-HTTP-002": _single(
        5,
        "Raise HSTS max-age to one year",
        "Longer downgrade protection.",
        "Set max-age=31536000.",
        verification="curl -sI https://{host}/ | grep -i strict-transport-security",
    ),
    "LZ-HTTP-003": _single(
        5,
        "Extend HSTS to subdomains",
        "Protects subdomains against SSL stripping.",
        "Add includeSubDomains after confirming all subdomains serve HTTPS.",
        verification="curl -sI https://{host}/ | grep -i strict-transport-security",
    ),
    "LZ-HTTP-004": _single(
        5,
        "Add baseline security headers",
        "Browser-side defence in depth.",
        "Add X-Content-Type-Options: nosniff and a CSP with frame-ancestors.",
        verification="curl -sI https://{host}/",
    ),
}


def build_recommendations(
    result: dict[str, Any], findings: list[dict[str, Any]], *, host: str, port: int
) -> list[dict[str, Any]]:
    """Return ``[{"stage": n, "recommendation": Recommendation}]`` sorted by stage, priority, finding."""
    probes = result.get("probes") or []
    primary = primary_observation(probes)
    if primary is None:
        return []
    hp = obs(probes, HYBRID_PREFERRED.id) or {}
    cert = primary.get("certificate") or {}
    server = ((result.get("http") or {}).get("headers") or {}).get("server")
    c: Ctx = {
        "host": host,
        "port": port,
        "connect": _connect_args(host, port),
        "group": hp.get("group") or primary.get("group"),
        "check": _openssl_check(host, port),
        "check1024": _openssl_check(host, port, "SecP384r1MLKEM1024"),
    }
    items: list[tuple[int, str | None, R]] = []
    parts = [
        f"TLS {primary.get('tls_version') or 'unknown'}",
        f"group {primary.get('group') or 'unknown'}",
        f"cipher {primary.get('cipher_suite') or 'unknown'}",
    ]
    if cert:
        key = " ".join(str(v) for v in (cert.get("public_key_algorithm"), cert.get("public_key_bits")) if v)
        issuer = cert.get("issuer") or "unknown issuer"
        parts.append(f"certificate {key or 'of unknown type'} issued by {issuer}")
    else:
        parts.append("no certificate captured")
    observed = ", ".join(parts)
    stage, rec = _r(
        1,
        f"Record the observed TLS profile of {host}",
        f"Observed at {primary['target']['ip']}:{port}: {observed}."
        + (
            f" The response carried 'server: {server}', which may indicate a CDN or proxy edge."
            if server
            else ""
        ),
        "Baseline for tracking migration progress.",
        "medium",
        "Add this endpoint and its observed algorithms to your cryptographic inventory, and confirm which "
        "component terminates TLS (CDN, load balancer or origin) — the scan cannot see behind the edge.",
        [],
        "No technical change.",
        "low",
        "Inventory entry exists with owner and terminating component.",
        ["ir8547"],
    )
    items.append((stage, None, rec))
    for f in findings:
        rule = RULES.get(f["id"])
        if rule:
            for stage, rec in rule(c, f):
                items.append((stage, f["id"], rec))
    stage, rec = _r(
        6,
        f"Re-scan {host} after each change and verify independently",
        f"Current observation: pqc_status={result.get('pqc_status')}, negotiated group {c['group']}.",
        "Confirms that changes took effect at the edge clients actually reach.",
        "medium",
        "Re-run the LatticeZero scan and the openssl command below from more than one network.",
        [],
        "No impact.",
        "low",
        c["check"],
        ["ecdhe_mlkem", "rfc8446"],
    )
    items.append((stage, None, rec))

    items.sort(key=lambda t: (t[0], _PRIORITY_ORDER[t[2]["priority"]], t[1] or "", t[2]["title"]))
    out = []
    for n, (stage, fid, rec) in enumerate(items, start=1):
        out.append({"stage": stage, "recommendation": {"id": f"LZ-REC-{n:03d}", "finding_id": fid, **rec}})
    return out


def roadmap(scan_id: str, target: str, recs: list[dict[str, Any]], generated_at: str | None = None) -> dict:
    stages = []
    for sid, key, name, summary in STAGES:
        stages.append(
            {
                "id": sid,
                "key": key,
                "name": name,
                "summary": summary,
                "recommendations": [r["recommendation"] for r in recs if r["stage"] == sid],
            }
        )
    return {
        "scan_id": scan_id,
        "target": target,
        "generated_at": generated_at or datetime.now(UTC).isoformat(),
        "stages": stages,
    }


def roadmap_for_scan(db: Session, scan: Scan) -> dict:
    """Migration plan (docs/API.md ``GET /migration/{scan_id}``) from stored rows, or computed if absent."""
    rows = sorted(scan.recommendations, key=lambda r: (r.stage, r.rec_id))
    if rows:
        recs = [{"stage": r.stage, "recommendation": r.data} for r in rows]
    elif scan.status == "completed" and (scan.result or {}).get("probes"):
        findings = sorted((f.data for f in scan.findings), key=lambda d: d["id"])
        recs = build_recommendations(scan.result, findings, host=scan.host, port=scan.port)
    else:
        recs = []
    from .serialize import iso

    return roadmap(scan.id, scan.target, recs, iso(scan.finished_at) if scan.finished_at else None)
