"""Assessment export ``latticezero.assessment/v1`` (schema: packages/shared/schemas/) and findings CSV.

The export is designed to be imported by external tools (e.g. a future QuantumGovern GRC module); this
module only produces the document — no GRC features live here.
"""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from .. import SCANNER_VERSION, __version__
from ..models import Scan
from . import migration, readiness
from .serialize import scan_to_dict

SCHEMA_VERSION = "latticezero.assessment/v1"
# $id of packages/shared/schemas/latticezero-assessment.v1.schema.json
SCHEMA_ID = "urn:latticezero:schema:assessment:v1"


def _observed_algorithms(scan_d: dict[str, Any]) -> dict[str, Any]:
    kx, suites = [], []
    for p in scan_d["probes"]:
        o = p["observation"]
        if o.get("ok"):
            kx.append(
                {
                    "probe": p["id"],
                    "group": o.get("group"),
                    "kind": o.get("group_kind"),
                    "tls_version": o.get("tls_version"),
                }
            )
            if o.get("cipher_suite") and o["cipher_suite"] not in suites:
                suites.append(o["cipher_suite"])
    tls = scan_d.get("tls") or {}
    cert = tls.get("certificate") or None
    hp = next((p["observation"] for p in scan_d["probes"] if p["id"] == "hybrid-preferred"), {}) or {}
    return {
        "key_exchange": kx,
        "cipher_suites": suites,
        "certificate": None
        if not cert
        else {
            "public_key_algorithm": cert.get("public_key_algorithm"),
            "public_key_bits": cert.get("public_key_bits"),
            "curve": cert.get("curve"),
            "signature_algorithm": cert.get("signature_algorithm"),
            "is_pqc": bool(cert.get("is_pqc")),
        },
        "peer_signature_algorithm": hp.get("peer_signature_algorithm"),
    }


def _standards(findings: list[dict], recs: list[dict]) -> list[dict[str, str]]:
    seen: dict[str, dict] = {}
    for item in [*findings, *recs]:
        for r in item.get("references") or []:
            seen.setdefault(r["url"], {"label": r["label"], "url": r["url"]})
    return sorted(seen.values(), key=lambda r: r["label"])


def assessment_export(db: Session, scan: Scan) -> dict[str, Any]:
    d = scan_to_dict(db, scan)
    plan = migration.roadmap_for_scan(db, scan)
    recs = []
    for stage in plan["stages"]:
        for r in stage["recommendations"]:
            recs.append({"stage": {"id": stage["id"], "key": stage["key"], "name": stage["name"]}, **r})
    ready = d["readiness"]
    tls = d.get("tls") or {}
    http = d.get("http") or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "assessment_id": d["id"],
        "generated_at": datetime.now(UTC).isoformat(),
        "generator": {
            "name": "LatticeZero",
            "version": __version__,
            "scanner_version": d["scanner_version"] or SCANNER_VERSION,
        },
        "is_demo": d["is_demo"],
        "target": {
            "asset_type": "tls_endpoint",
            "input": d["target"],
            "host": d["host"],
            "port": d["port"],
            "ip": d["ip"],
            "resolved_ips": d["resolved_ips"],
        },
        "assessment": {
            "status": d["status"],
            "error": d["error"],
            "created_at": d["created_at"],
            "started_at": d["started_at"],
            "completed_at": d["finished_at"],
            "duration_ms": d["duration_ms"],
            "pqc_status": d["pqc_status"],
        },
        "observed_algorithms": _observed_algorithms(d),
        "tls_configuration": {
            "versions": tls.get("versions") or {},
            "negotiated_group": tls.get("negotiated_group"),
            "classical_group": tls.get("classical_group"),
            "hybrid_groups": tls.get("hybrid_groups") or {},
            "cipher_suite": tls.get("cipher_suite"),
            "certificate": tls.get("certificate"),
            "chain": tls.get("chain") or [],
            "verification": tls.get("verification"),
            "http": {"status": http.get("status"), "hsts": http.get("hsts"), "error": http.get("error")},
        },
        "evidence": {
            "probes": [
                {"id": p["id"], "label": p["label"], "purpose": p["purpose"], "observation": p["observation"]}
                for p in d["probes"]
            ]
        },
        "findings": d["findings"],
        "readiness": None
        if not ready
        else {
            "model_version": readiness.MODEL_VERSION,
            "score": ready["score"],
            "max_score": ready["max_score"],
            "coverage": ready["coverage"],
            "band": {k: ready["band"][k] for k in ("id", "label", "range")},
            "categories": [
                {k: c[k] for k in ("id", "name", "max_points", "awarded", "missing", "unknown", "confidence")}
                for c in ready["categories"]
            ],
            "disclaimer": ready["disclaimer"],
        },
        "recommendations": recs,
        "limitations": d["limitations"],
        "standards_references": _standards(d["findings"], recs),
    }


_CSV_FIELDS = [
    "scan_id",
    "target",
    "finding_id",
    "severity",
    "category",
    "confidence",
    "title",
    "description",
    "evidence",
    "business_impact",
    "remediation",
    "references",
]


def _cell(value: Any) -> str:
    s = "" if value is None else str(value)
    # Neutralise spreadsheet formula injection (OWASP CSV injection guidance).
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def findings_csv(db: Session, scan: Scan) -> str:
    d = scan_to_dict(db, scan)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(_CSV_FIELDS)
    for f in d["findings"]:
        w.writerow(
            [
                _cell(v)
                for v in (
                    d["id"],
                    d["target"],
                    f["id"],
                    f["severity"],
                    f["category"],
                    f["confidence"],
                    f["title"],
                    f["description"],
                    "; ".join(f"{e['label']}: {e['value']}" for e in f["evidence"]),
                    f["business_impact"],
                    f["remediation"],
                    " ".join(r["url"] for r in f["references"]),
                )
            ]
        )
    return buf.getvalue()
