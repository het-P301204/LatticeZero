"""DB rows → API shapes (docs/API.md ``Scan`` and ``ScanSummary``)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..models import Scan
from .findings import SEVERITY_ORDER


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:  # SQLite returns naive datetimes; they are stored as UTC
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def scan_summary(scan: Scan) -> dict[str, Any]:
    return {
        "id": scan.id,
        "target": scan.target,
        "host": scan.host,
        "status": scan.status,
        "pqc_status": scan.pqc_status,
        "score": scan.score,
        "coverage": scan.coverage,
        "band": scan.band,
        "created_at": iso(scan.created_at),
        "finished_at": iso(scan.finished_at),
        "is_demo": bool(scan.is_demo),
    }


def sorted_findings(scan: Scan) -> list[dict[str, Any]]:
    data = [f.data for f in scan.findings]
    return sorted(data, key=lambda d: (SEVERITY_ORDER.get(d.get("severity"), 9), d.get("id", "")))


def scan_to_dict(db: Session, scan: Scan) -> dict[str, Any]:
    result = scan.result or {}
    return {
        "id": scan.id,
        "target": scan.target,
        "host": scan.host,
        "port": scan.port,
        "resolved_ips": list(scan.resolved_ips or []),
        "ip": scan.ip,
        "status": scan.status,
        "error": scan.error,
        "created_at": iso(scan.created_at),
        "started_at": iso(scan.started_at),
        "finished_at": iso(scan.finished_at),
        "duration_ms": scan.duration_ms,
        "scanner_version": scan.scanner_version,
        "is_demo": bool(scan.is_demo),
        "pqc_status": scan.pqc_status,
        "probes": result.get("probes") or [],
        "tls": result.get("tls"),
        "http": result.get("http"),
        "findings": sorted_findings(scan),
        "readiness": scan.readiness.data if scan.readiness is not None else None,
        "limitations": result.get("limitations") or [],
    }
