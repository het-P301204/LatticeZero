"""Readiness assessment for a scan (docs/API.md ``GET /readiness/{scan_id}``; decision D7)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..errors import ApiError
from ..models import Scan

router = APIRouter(prefix="/readiness", tags=["readiness"])


@router.get("/{scan_id}")
def get_readiness(scan_id: str, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id) if len(scan_id) <= 36 else None
    if scan is None:
        raise ApiError(404, "not_found", "Scan not found")
    if scan.readiness is None:
        raise ApiError(
            404,
            "not_found",
            "No readiness assessment for this scan: it has not completed, or no "
            "TLS connection could be established",
        )
    return scan.readiness.data
