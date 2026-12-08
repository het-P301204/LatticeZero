"""Realistic sample data shaped like docs/API.md, used to seed rows and monkeypatch scanner bridges."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from latticezero.models import Finding, ReadinessAssessment, Scan

PEM_PRIVATE = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFAKEKEYMATERIAL\n-----END PRIVATE KEY-----"


def sample_scan(scan_id: str, target: str = "https://example.org", with_secret: bool = False) -> dict:
    obs = {
        "ok": True,
        "error": None,
        "error_code": None,
        "tls_version": "TLSv1.3",
        "group": "X25519MLKEM768",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "handshake_ms": 12.4,
        "bytes_sent": 1508,
        "bytes_received": 4866,
    }
    cert = {
        "subject": "CN=example.org",
        "issuer": "CN=Example CA",
        "serial": "01",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "days_remaining": 24,
        "public_key_algorithm": "EC",
        "public_key_bits": 256,
        "curve": "secp256r1",
        "signature_algorithm": "ecdsa-with-SHA256",
        "san": ["example.org"],
        "sha256": "ab" * 32,
        "is_pqc": False,
    }
    evidence = [{"label": "Negotiated group", "value": "x25519"}]
    if with_secret:
        evidence.append({"label": "Debug", "value": PEM_PRIVATE})
    findings = [
        {
            "id": "LZ-AUTH-001",
            "title": "Certificate uses classical signatures",
            "severity": "medium",
            "category": "authentication",
            "description": "The leaf certificate is signed with ECDSA P-256.",
            "evidence": evidence,
            "business_impact": "Authentication is not post-quantum.",
            "remediation": "Track PQC certificate availability.",
            "confidence": "high",
            "references": [{"label": "FIPS 204", "url": "https://csrc.nist.gov/pubs/fips/204/final"}],
        },
        {
            "id": "LZ-KEX-001",
            "title": "No hybrid key exchange negotiated",
            "severity": "high",
            "category": "key_establishment",
            "description": "Only X25519 was negotiated.",
            "evidence": evidence,
            "business_impact": "Recorded traffic could be decrypted later.",
            "remediation": "Enable X25519MLKEM768.",
            "references": [],
            "confidence": "high",
        },
        {
            "id": "LZ-HTTP-001",
            "title": "HSTS present",
            "severity": "info",
            "category": "http",
            "description": "Strict-Transport-Security is set.",
            "evidence": [],
            "business_impact": "",
            "remediation": "",
            "references": [],
            "confidence": "medium",
        },
    ]
    checks = [
        {
            "id": "kex-hybrid",
            "label": "Hybrid group negotiated",
            "points": 25,
            "awarded": 0,
            "status": "fail",
            "detail": "x25519 only",
        }
    ]
    readiness = {
        "score": 62,
        "max_score": 100,
        "coverage": 90,
        "band": {
            "id": "transitioning",
            "label": "Transitioning",
            "range": [50, 74],
            "description": "Some controls in place.",
        },
        "categories": [
            {
                "id": "key_establishment",
                "name": "Post-quantum or hybrid key establishment",
                "max_points": 35,
                "awarded": 10,
                "missing": 25,
                "unknown": 0,
                "confidence": "high",
                "methodology": "Probe groups.",
                "evidence": [],
                "unknowns": ["Origin server not observable"],
                "recommendations": [],
                "checks": checks,
            }
        ],
        "disclaimer": "Custom engineering assessment of externally observable TLS configuration.",
    }
    return {
        "id": scan_id,
        "target": target,
        "host": "example.org",
        "port": 443,
        "ip": "93.184.215.14",
        "status": "completed",
        "created_at": "2026-12-08T10:00:00Z",
        "started_at": "2026-12-08T10:00:01Z",
        "finished_at": "2026-12-08T10:00:09Z",
        "duration_ms": 8000.0,
        "scanner_version": "0.1.0",
        "is_demo": False,
        "pqc_status": "classical_only",
        "probes": [
            {"id": "hybrid-preferred", "label": "Hybrid preferred", "purpose": "x", "observation": obs}
        ],
        "tls": {
            "versions": {"TLSv1.3": "supported", "TLSv1.2": "supported", "TLSv1.1": "not_supported"},
            "negotiated_group": "x25519",
            "classical_group": "x25519",
            "hybrid_groups": {"X25519MLKEM768": "not_negotiated"},
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "certificate": cert,
            "chain": [
                {
                    "subject": "CN=example.org",
                    "issuer": "CN=Example CA",
                    "public_key_algorithm": "EC",
                    "public_key_bits": 256,
                    "signature_algorithm": "ecdsa-with-SHA256",
                    "not_after": "2027-01-01T00:00:00Z",
                }
            ],
            "verification": {"trusted": True, "code": 0, "message": "ok", "hostname_match": True},
        },
        "http": {
            "status": 200,
            "headers": {},
            "hsts": {"present": True, "max_age": 31536000, "include_subdomains": True, "preload": False},
            "error": None,
        },
        "findings": findings,
        "readiness": readiness,
        "limitations": ["Public scans observe the edge (CDN / reverse proxy)."],
    }


def sample_roadmap(scan_id: str) -> dict:
    names = ["discovery", "prioritisation", "preparation", "pilot", "production", "validation"]
    stages = []
    for i, key in enumerate(names, 1):
        recs = []
        if i == 3:
            recs = [
                {
                    "id": "LZ-REC-001",
                    "finding_id": "LZ-KEX-001",
                    "title": "Enable hybrid key exchange",
                    "description": "Enable X25519MLKEM768 on the TLS terminator.",
                    "technical_impact": "Larger ClientHello.",
                    "priority": "high",
                    "action": "Upgrade to OpenSSL 3.5 or later.",
                    "dependencies": [],
                    "compatibility": "Clients without support fall back to X25519.",
                    "complexity": "medium",
                    "verification": "Re-run the assessment.",
                    "references": [],
                }
            ]
        stages.append(
            {
                "id": i,
                "key": key,
                "name": key.capitalize(),
                "summary": f"Stage {i} summary.",
                "recommendations": recs,
            }
        )
    return {
        "scan_id": scan_id,
        "target": "https://example.org",
        "generated_at": "2026-12-08T10:00:10Z",
        "stages": stages,
    }


def sample_benchmark(run_id: str = "00000000-0000-0000-0000-000000000001") -> dict:
    def res(alg, op, med, thr=None):
        return {
            "algorithm": alg,
            "provider": "pyca",
            "operation": op,
            "unit": "ms",
            "samples": [med] * 3,
            "stats": {"n": 3, "min": med, "max": med, "mean": med, "median": med, "stdev": 0.0, "p95": med},
            "throughput_mib_s": thr,
        }

    return {
        "id": run_id,
        "status": "completed",
        "progress": 1.0,
        "category": "kem",
        "algorithms": ["ML-KEM-768"],
        "config": {"iterations": 3, "warmup": 1},
        "created_at": "2026-12-08T10:00:00Z",
        "finished_at": "2026-12-08T10:00:01Z",
        "error": None,
        "is_demo": False,
        "environment": {
            "platform": "test",
            "machine": "x",
            "cpu": "cpu",
            "cpu_count": 4,
            "python": "3.12",
            "providers": [{"id": "pyca", "name": "pyca/cryptography", "version": "51", "available": True}],
        },
        "results": [
            res("ML-KEM-768", "keygen", 0.13),
            res("ML-KEM-768", "encapsulate", 0.04),
            res("AES-256-GCM", "encrypt", 1.2, 800.0),
        ],
        "sizes": [
            {
                "algorithm": "ML-KEM-768",
                "public_key": 1184,
                "private_key": 86,
                "ciphertext": 1088,
                "signature": None,
                "shared_secret": 32,
                "source": "measured",
                "public_key_encoding": "raw",
                "private_key_encoding": "PKCS#8 DER (pyca)",
            }
        ],
        "reference_sizes": [
            {
                "algorithm": "ML-KEM-768",
                "public_key": 1184,
                "private_key": 2400,
                "ciphertext": 1088,
                "signature": None,
                "source": "FIPS 203 Table 3",
            }
        ],
        "notes": ["Memory usage of native code is not reliably measurable from Python and is not reported."],
        "tls_summary": [
            {
                "algorithm": "hybrid",
                "group": "X25519MLKEM768",
                "bytes_sent": 1500,
                "bytes_received": 4000,
                "ok_handshakes": 3,
                "failed_handshakes": 0,
            }
        ],
    }


def seed_scan(
    db,
    *,
    status="completed",
    score=62,
    coverage=90,
    band="transitioning",
    pqc="hybrid_confirmed",
    group="X25519MLKEM768",
    cert=None,
    days_old=0,
    is_demo=False,
    host="a.example",
) -> Scan:
    created = datetime.now(UTC) - timedelta(days=days_old)
    scan = Scan(
        target=f"https://{host}",
        host=host,
        port=443,
        status=status,
        pqc_status=pqc,
        negotiated_group=group,
        score=score,
        coverage=coverage,
        band=band,
        scanner_version="0.1.0",
        is_demo=is_demo,
        created_at=created,
        finished_at=created,
        result={"tls": {"certificate": cert}} if cert else {},
    )
    db.add(scan)
    db.flush()
    db.add(
        Finding(
            scan_id=scan.id,
            finding_id="LZ-KEX-001",
            title="No hybrid key exchange",
            severity="high",
            category="key_establishment",
            confidence="high",
            data={},
        )
    )
    db.add(
        ReadinessAssessment(
            scan_id=scan.id, score=score or 0, coverage=coverage or 0, band=band or "early_stage", data={}
        )
    )
    db.commit()
    return scan


def count_pdf_pages(pdf: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page(?![a-zA-Z])", pdf))
