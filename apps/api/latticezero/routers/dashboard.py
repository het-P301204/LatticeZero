"""Dashboard aggregations computed from real database rows (docs/API.md "GET /dashboard")."""

from __future__ import annotations

from collections import Counter
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import ActivityEvent, BenchmarkRun, Finding, Scan
from ..reports.export import iso
from ..scanner.persist import not_ephemeral

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
DB = Annotated[Session, Depends(get_db)]

BANDS = [
    ("early_stage", "Early-stage"),
    ("developing", "Developing"),
    ("transitioning", "Transitioning"),
    ("advanced_transition", "Advanced transition"),
    ("high_observed_readiness", "High observed readiness"),
]
CURVES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def scan_summary(s: Scan) -> dict:
    return {
        "id": s.id,
        "target": s.target,
        "host": s.host,
        "status": s.status,
        "pqc_status": s.pqc_status,
        "score": s.score,
        "coverage": s.coverage,
        "band": s.band,
        "created_at": iso(s.created_at),
        "finished_at": iso(s.finished_at),
        "is_demo": s.is_demo,
    }


def certificate_label(cert: dict | None) -> str | None:
    """Human label such as ``EC P-256``, ``RSA 2048``, ``Ed25519`` or ``ML-DSA-65``."""
    if not isinstance(cert, dict):
        return None
    algo = cert.get("public_key_algorithm")
    if not algo:
        return None
    if algo == "EC":
        curve = cert.get("curve")
        return f"EC {CURVES.get(curve, curve)}" if curve else "EC"
    bits = cert.get("public_key_bits")
    if algo == "RSA" and bits:
        return f"RSA {bits}"
    return str(algo)


@router.get("")
def dashboard(db: DB) -> dict:
    # Scans run with history turned off are never listed or counted.
    visible = not_ephemeral()
    completed = and_(Scan.status == "completed", visible)
    total_scans = db.scalar(select(func.count()).select_from(Scan).where(visible)) or 0
    completed_scans = db.scalar(select(func.count()).select_from(Scan).where(completed)) or 0
    hybrid = (
        db.scalar(
            select(func.count()).select_from(Scan).where(completed, Scan.pqc_status == "hybrid_confirmed")
        )
        or 0
    )
    avg_score = db.scalar(select(func.avg(Scan.score)).where(completed, Scan.score.is_not(None)))
    avg_cov = db.scalar(select(func.avg(Scan.coverage)).where(completed, Scan.coverage.is_not(None)))
    bench_runs = db.scalar(select(func.count()).select_from(BenchmarkRun)) or 0

    bands = dict(
        db.execute(
            select(Scan.band, func.count()).where(completed, Scan.band.is_not(None)).group_by(Scan.band)
        ).all()
    )
    groups = db.execute(
        select(Scan.negotiated_group, func.count())
        .where(completed, Scan.negotiated_group.is_not(None))
        .group_by(Scan.negotiated_group)
        .order_by(func.count().desc(), Scan.negotiated_group)
    ).all()

    cert_counts: Counter[str] = Counter()
    for (result,) in db.execute(select(Scan.result).where(completed)):
        label = certificate_label(((result or {}).get("tls") or {}).get("certificate"))
        if label:
            cert_counts[label] += 1

    has_demo = bool(
        db.scalar(select(func.count()).select_from(Scan).where(Scan.is_demo.is_(True)))
        or db.scalar(select(func.count()).select_from(BenchmarkRun).where(BenchmarkRun.is_demo.is_(True)))
    )

    recent_scans: list[dict] = []
    recent_findings: list[dict] = []
    activity: list[dict] = []
    if not get_settings().is_public:  # other visitors' targets must not leak in public mode
        recent_scans = [
            scan_summary(s)
            for s in db.scalars(select(Scan).where(visible).order_by(Scan.created_at.desc()).limit(5))
        ]
        rows = db.execute(
            select(Finding, Scan.target)
            .join(Scan, Scan.id == Finding.scan_id)
            .where(visible)
            .order_by(Finding.created_at.desc(), Finding.id.desc())
            .limit(10)
        ).all()
        recent_findings = [
            {
                "scan_id": f.scan_id,
                "target": target,
                "id": f.finding_id,
                "title": f.title,
                "severity": f.severity,
            }
            for f, target in rows
        ]
        activity = [
            {"kind": a.kind, "summary": a.summary, "created_at": iso(a.created_at)}
            for a in db.scalars(
                select(ActivityEvent)
                .order_by(ActivityEvent.created_at.desc(), ActivityEvent.id.desc())
                .limit(10)
            )
        ]

    return {
        "totals": {
            "scans": total_scans,
            "completed_scans": completed_scans,
            "hybrid_confirmed": hybrid,
            "avg_score": round(float(avg_score), 1) if avg_score is not None else None,
            "avg_coverage": round(float(avg_cov), 1) if avg_cov is not None else None,
            "benchmark_runs": bench_runs,
        },
        "recent_scans": recent_scans,
        "score_distribution": [
            {"band": b, "label": label, "count": int(bands.get(b, 0))} for b, label in BANDS
        ],
        "group_usage": [{"group": g, "count": c} for g, c in groups],
        "certificate_algorithms": [
            {"algorithm": a, "count": c}
            for a, c in sorted(cert_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "recent_findings": recent_findings,
        "activity": activity,
        "has_demo_data": has_demo,
    }
