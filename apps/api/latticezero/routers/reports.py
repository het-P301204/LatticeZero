"""Report generation: PDF / JSON / CSV for scans and benchmarks, plus the generation log."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import attest
from ..config import get_settings
from ..db import get_db
from ..errors import ApiError
from ..models import BenchmarkRun, ReportRecord, Scan
from ..reports import pdf, sources
from ..reports.export import iso, to_csv, to_json
from ..security import rate_limit
from ..store import log_activity
from .benchmarks import CSV_COLUMNS as BENCH_CSV_COLUMNS
from .benchmarks import csv_rows as bench_csv_rows
from .benchmarks import detail as benchmark_detail

router = APIRouter(prefix="/reports", tags=["reports"])
DB = Annotated[Session, Depends(get_db)]

ScanKind = Literal["readiness", "tls", "migration", "consolidated"]
SCAN_KINDS = ("readiness", "tls", "migration", "consolidated")
TITLES = {
    **{k: v["title"] for k, v in pdf.SCAN_KINDS.items()},
    "benchmark": "Benchmark Report",
    "signature-verification": "Signature Verification Report",
}


class SignatureVerificationReport(BaseModel):
    """Only the attestation from /signatures/verify; the file name is a label the user chose."""

    model_config = ConfigDict(extra="ignore")

    attestation: str = Field(min_length=1, max_length=attest.MAX_TOKEN_CHARS)
    file_name: str | None = Field(default=None, max_length=255)


def _record(db: Session, kind: str, subject: str | None, fmt: str, title: str) -> None:
    db.add(ReportRecord(kind=kind, subject_id=subject, format=fmt, title=title[:200]))
    db.commit()
    log_activity(db, "report", f"{title} generated ({fmt})", subject)


def _attachment(data: bytes, media: str, name: str) -> Response:
    return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _completed_scan(db: Session, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(404, "not_found", "Scan not found")
    if scan.status != "completed":
        raise ApiError(
            409, "conflict", "The scan has not completed; a report is only available for completed scans"
        )
    return scan


def _scan_csv(kind: str, scan: dict, roadmap: dict | None) -> bytes:
    if kind == "readiness":
        rows = [
            {
                "category": c.get("name"),
                "check": k.get("label"),
                "status": k.get("status"),
                "points": k.get("points"),
                "awarded": k.get("awarded"),
                "detail": k.get("detail"),
            }
            for c in (scan.get("readiness") or {}).get("categories") or []
            for k in c.get("checks") or []
        ]
        return to_csv(["category", "check", "status", "points", "awarded", "detail"], rows)
    if kind == "tls":
        rows = []
        for p in scan.get("probes") or []:
            o = p.get("observation") or {}
            rows.append(
                {
                    "probe": p.get("id"),
                    "ok": o.get("ok"),
                    "tls_version": o.get("tls_version"),
                    "group": o.get("group"),
                    "cipher_suite": o.get("cipher_suite"),
                    "handshake_ms": o.get("handshake_ms"),
                    "bytes_sent": o.get("bytes_sent"),
                    "bytes_received": o.get("bytes_received"),
                }
            )
        return to_csv(
            [
                "probe",
                "ok",
                "tls_version",
                "group",
                "cipher_suite",
                "handshake_ms",
                "bytes_sent",
                "bytes_received",
            ],
            rows,
        )
    if kind == "migration":
        rows = [
            {
                "stage": st.get("id"),
                "stage_name": st.get("name"),
                "id": r.get("id"),
                "finding_id": r.get("finding_id"),
                "title": r.get("title"),
                "priority": r.get("priority"),
                "complexity": r.get("complexity"),
                "action": r.get("action"),
            }
            for st in (roadmap or {}).get("stages") or []
            for r in st.get("recommendations") or []
        ]
        return to_csv(
            ["stage", "stage_name", "id", "finding_id", "title", "priority", "complexity", "action"], rows
        )
    rows = [
        {
            "id": f.get("id"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "category": f.get("category"),
            "confidence": f.get("confidence"),
            "remediation": f.get("remediation"),
        }
        for f in scan.get("findings") or []
    ]
    return to_csv(["id", "title", "severity", "category", "confidence", "remediation"], rows)


def _scan_json(db: Session, kind: str, scan_row: Scan, scan: dict, roadmap: dict | None) -> Any:
    if kind == "readiness":
        return {
            "scan_id": scan.get("id"),
            "target": scan.get("target"),
            "pqc_status": scan.get("pqc_status"),
            "readiness": scan.get("readiness"),
            "limitations": scan.get("limitations"),
        }
    if kind == "tls":
        return {
            "scan_id": scan.get("id"),
            "target": scan.get("target"),
            "pqc_status": scan.get("pqc_status"),
            "tls": scan.get("tls"),
            "probes": scan.get("probes"),
            "http": scan.get("http"),
        }
    if kind == "migration":
        return roadmap
    return sources.assessment(db, scan_row)


@router.get("", dependencies=[Depends(rate_limit("report-log", 60))])
def list_reports(db: DB) -> dict:
    if get_settings().is_public:
        return {"items": []}
    rows = db.scalars(select(ReportRecord).order_by(ReportRecord.created_at.desc()).limit(100))
    return {
        "items": [
            {
                "id": r.id,
                "kind": r.kind,
                "subject_id": r.subject_id,
                "format": r.format,
                "created_at": iso(r.created_at),
                "title": r.title,
            }
            for r in rows
        ]
    }


@router.post("/signature-verification", dependencies=[Depends(rate_limit("report", 30))])
def signature_verification_report(body: SignatureVerificationReport, db: DB) -> Response:
    facts = attest.verify("signature-verification", body.attestation)
    data = {
        "valid": facts.get("valid") is True,
        "algorithm": facts.get("algorithm"),
        "signature_algorithm": facts.get("algorithm"),
        "message_sha256": facts.get("message_sha256"),
        "public_key_fingerprint": facts.get("public_key_fingerprint"),
        "reason": facts.get("reason"),
        "timing_ms": facts.get("timing_ms"),
        "verified_at": datetime.fromtimestamp(facts["issued_at"], UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "file_name": re.sub(r"[\x00-\x1f\x7f]", "", body.file_name) if body.file_name else None,
    }
    content = pdf.build_signature_report(data)
    _record(db, "signature-verification", None, "pdf", TITLES["signature-verification"])
    return _attachment(content, "application/pdf", "latticezero-signature-verification.pdf")


@router.get("/{kind}/{subject_id}", dependencies=[Depends(rate_limit("report", 30))])
def generate_report(
    kind: str, subject_id: str, db: DB, format: Literal["pdf", "json", "csv"] = "pdf"
) -> Response:
    short = subject_id[:8]
    if kind == "benchmark":
        run = db.get(BenchmarkRun, subject_id)
        if run is None:
            raise ApiError(404, "not_found", "Benchmark run not found")
        if run.status in ("queued", "running"):
            raise ApiError(409, "conflict", "The benchmark has not finished")
        detail = benchmark_detail(db, run)
        name = f"latticezero-benchmark-{short}"
        if format == "pdf":
            resp = _attachment(pdf.build_benchmark_report(detail), "application/pdf", f"{name}.pdf")
        elif format == "csv":
            resp = _attachment(
                to_csv(BENCH_CSV_COLUMNS, bench_csv_rows(detail)), "text/csv; charset=utf-8", f"{name}.csv"
            )
        else:
            resp = _attachment(to_json(detail), "application/json", f"{name}.json")
        _record(db, kind, subject_id, format, TITLES[kind])
        return resp

    if kind not in SCAN_KINDS:
        raise ApiError(404, "not_found", f"Unknown report kind: {kind[:40]}")
    scan_row = _completed_scan(db, subject_id)
    scan = sources.scan_dict(db, scan_row)
    roadmap = sources.roadmap(db, scan_row) if kind in ("migration", "consolidated") else None
    name = f"latticezero-{kind}-{short}"
    if format == "pdf":
        resp = _attachment(pdf.build_scan_report(kind, scan, roadmap), "application/pdf", f"{name}.pdf")
    elif format == "csv":
        resp = _attachment(_scan_csv(kind, scan, roadmap), "text/csv; charset=utf-8", f"{name}.csv")
    else:
        resp = _attachment(
            to_json(_scan_json(db, kind, scan_row, scan, roadmap)), "application/json", f"{name}.json"
        )
    _record(db, kind, subject_id, format, TITLES[kind])
    return resp
