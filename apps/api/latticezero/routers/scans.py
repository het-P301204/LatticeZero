"""Website scanner API (docs/API.md "Website scanner"; decisions D6, D8, D10)."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from functools import partial
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import SCANNER_VERSION
from ..config import get_settings
from ..db import get_db, session_scope
from ..errors import ApiError
from ..jobs import JobCancelled, JobContext, runner
from ..models import Scan
from ..native import tls
from ..scanner import probe, ssrf
from ..scanner.export import assessment_export, findings_csv
from ..scanner.persist import not_ephemeral, persist_analysis, purge_ephemeral
from ..scanner.serialize import scan_summary, scan_to_dict
from ..security import rate_limit, require_local_mode
from ..store import get_app_settings, log_activity

log = logging.getLogger("latticezero.scans")
router = APIRouter(prefix="/scans", tags=["scans"])
ACTIVE = ("queued", "running")


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048, description="Domain or https URL")
    port: int | None = Field(default=None, ge=1, le=65535)
    authorized: bool = Field(description="Must be true: you confirm you are authorised to assess the target")


def _get(db: Session, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id) if len(scan_id) <= 36 else None
    if scan is None:
        raise ApiError(404, "not_found", "Scan not found")
    return scan


@router.post(
    "", status_code=202, dependencies=[Depends(rate_limit("scan", get_settings().scan_rate_per_minute))]
)
def create_scan(body: ScanCreate, db: Session = Depends(get_db)) -> dict:
    if body.authorized is not True:
        raise ApiError(
            422,
            "validation_error",
            "Confirm that you are authorised to assess this target (authorized: true).",
        )
    if not tls.available():
        raise ApiError(503, "engine_unavailable", "TLS scanning requires native OpenSSL >= 3.5")
    target = ssrf.parse_target(body.target, body.port)
    resolved = ssrf.resolve_and_validate(target)  # pins the IP; the job never resolves again
    purge_ephemeral(db)
    persist = bool(get_app_settings(db)["persist_scan_history"])
    scan = Scan(
        target=target.target,
        host=target.host,
        port=target.port,
        ip=resolved.ip,
        resolved_ips=resolved.resolved_ips,
        status="queued",
        scanner_version=SCANNER_VERSION,
        result={} if persist else {"ephemeral": True},
    )
    db.add(scan)
    db.commit()
    try:
        runner("scans").submit(scan.id, partial(_run_scan, scan.id, resolved), get_settings().scan_timeout_s)
    except ApiError:
        db.delete(scan)
        db.commit()
        raise
    if persist:
        log_activity(db, "scan", f"TLS readiness scan queued for {target.host}", ref_id=scan.id)
    return {"id": scan.id, "status": "queued"}


def _finish(scan_id: str, status: str, error: str | None, t0: float) -> None:
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is not None and scan.status in ACTIVE:
            scan.status, scan.error = status, error
            scan.finished_at = datetime.now(UTC)
            scan.duration_ms = round((time.perf_counter() - t0) * 1000, 1)


def _run_scan(scan_id: str, resolved: ssrf.ResolvedTarget, ctx: JobContext) -> None:
    t0 = time.perf_counter()
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return
        scan.status, scan.started_at = "running", datetime.now(UTC)
    try:
        probes, http, notes = probe.run_probes(resolved, ctx)
        result = probe.analyze(
            probes,
            http,
            ip=resolved.ip,
            port=resolved.target.port,
            resolved_ips=resolved.resolved_ips,
            notes=notes,
        )
    except JobCancelled:
        _finish(scan_id, "cancelled", None, t0)
        return
    except Exception:
        log.exception("scan %s failed", scan_id)
        _finish(scan_id, "failed", "Internal scanner error", t0)
        return
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != "running":  # cancelled or deleted meanwhile
            return
        persist_analysis(db, scan, result)
        scan.status = "completed"
        scan.finished_at = datetime.now(UTC)
        scan.duration_ms = round((time.perf_counter() - t0) * 1000, 1)


@router.get("")
def list_scans(
    limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0), db: Session = Depends(get_db)
) -> dict:
    require_local_mode("Scan history")
    purge_ephemeral(db)
    base = select(Scan).where(not_ephemeral())
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(Scan.created_at.desc()).limit(limit).offset(offset))
    return {"items": [scan_summary(s) for s in rows], "total": total}


@router.delete("")
def purge_scans(db: Session = Depends(get_db)) -> dict:
    require_local_mode("Purging scan history")
    n = 0
    for scan in list(db.scalars(select(Scan).where(Scan.is_demo.is_(False)))):
        if scan.status in ACTIVE:
            runner("scans").cancel(scan.id)
        db.delete(scan)
        n += 1
    db.commit()
    if n:
        log_activity(db, "scan", f"Scan history purged ({n} scans)")
    return {"deleted": n}


@router.get("/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> dict:
    return scan_to_dict(db, _get(db, scan_id))


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: str, db: Session = Depends(get_db)) -> dict:
    scan = _get(db, scan_id)
    if scan.status in ACTIVE:
        runner("scans").cancel(scan.id)
        scan.status = "cancelled"
        scan.finished_at = datetime.now(UTC)
        db.commit()
    return {"id": scan.id, "status": scan.status}


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: str, db: Session = Depends(get_db)) -> Response:
    # No accounts: in public mode a shared scan link must not be enough to delete the scan.
    require_local_mode("Deleting scans")
    scan = _get(db, scan_id)
    if scan.status in ACTIVE:
        runner("scans").cancel(scan.id)
    db.delete(scan)
    db.commit()
    return Response(status_code=204)


@router.get("/{scan_id}/export")
def export_scan(
    scan_id: str, fmt: Literal["json", "csv"] = Query("json", alias="format"), db: Session = Depends(get_db)
) -> Response:
    scan = _get(db, scan_id)
    name = f"latticezero-assessment-{scan.id}"
    if fmt == "csv":
        return Response(
            findings_csv(db, scan),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}-findings.csv"'},
        )
    return JSONResponse(
        assessment_export(db, scan), headers={"Content-Disposition": f'attachment; filename="{name}.json"'}
    )
