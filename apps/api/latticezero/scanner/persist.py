"""Write an analysed scan result and everything derived from it (findings, readiness, roadmap) to the DB.

Shared by the live scan job and the demo seeder so both run the same deterministic rule engines.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Finding, MigrationRecommendation, ReadinessAssessment, Scan, TlsObservation
from . import findings as findings_mod
from . import migration, readiness

EPHEMERAL_TTL = timedelta(hours=1)


def not_ephemeral():
    """SQL condition for scans that may be listed: not run with history turned off."""
    return func.coalesce(Scan.result["ephemeral"].as_boolean(), False).is_(False)


def persist_analysis(db: Session, scan: Scan, result: dict[str, Any]) -> None:
    """Store ``result`` (from probe.analyze) on ``scan`` plus all derived rows. Caller commits."""
    found = findings_mod.evaluate(result)
    ready = readiness.assess(result)
    recs = migration.build_recommendations(result, found, host=scan.host, port=scan.port)
    keep = {k: result[k] for k in ("probes", "tls", "http", "limitations")}
    if (scan.result or {}).get("ephemeral"):
        keep["ephemeral"] = True
    scan.result = keep
    scan.pqc_status = result["pqc_status"]
    scan.negotiated_group = (result.get("tls") or {}).get("negotiated_group")
    scan.score = ready["score"] if ready else None
    scan.coverage = ready["coverage"] if ready else None
    scan.band = ready["band"]["id"] if ready else None
    for p in result["probes"]:
        o = p["observation"]
        scan.observations.append(
            TlsObservation(
                probe_id=p["id"],
                ok=bool(o["ok"]),
                tls_version=o.get("tls_version"),
                group=o.get("group"),
                cipher_suite=o.get("cipher_suite"),
                handshake_ms=o.get("handshake_ms"),
                bytes_sent=o.get("bytes_sent"),
                bytes_received=o.get("bytes_received"),
                data=o,
            )
        )
    for f in found:
        scan.findings.append(
            Finding(
                finding_id=f["id"],
                title=f["title"][:200],
                severity=f["severity"],
                category=f["category"],
                confidence=f["confidence"],
                data=f,
            )
        )
    if ready:
        scan.readiness = ReadinessAssessment(
            score=ready["score"],
            coverage=ready["coverage"],
            band=ready["band"]["id"],
            model_version=readiness.MODEL_VERSION,
            data=ready,
        )
    for r in recs:
        rec = r["recommendation"]
        scan.recommendations.append(
            MigrationRecommendation(
                rec_id=rec["id"],
                finding_id=rec["finding_id"],
                stage=r["stage"],
                priority=rec["priority"],
                data=rec,
            )
        )


def purge_ephemeral(db: Session) -> int:
    """Delete scans created while ``persist_scan_history`` was off, once older than EPHEMERAL_TTL."""
    cutoff = datetime.now(UTC) - EPHEMERAL_TTL
    n = 0
    for scan in list(db.scalars(select(Scan).where(Scan.created_at < cutoff, Scan.is_demo.is_(False)))):
        if (scan.result or {}).get("ephemeral") and scan.status not in ("queued", "running"):
            db.delete(scan)
            n += 1
    if n:
        db.commit()
    return n
