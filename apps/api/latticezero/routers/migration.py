"""Migration roadmap for a scan (docs/API.md ``GET /migration/{scan_id}``)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..errors import ApiError
from ..models import Scan
from ..scanner.migration import roadmap_for_scan

router = APIRouter(prefix="/migration", tags=["migration"])


@router.get("/{scan_id}")
def get_migration(scan_id: str, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id) if len(scan_id) <= 36 else None
    if scan is None:
        raise ApiError(404, "not_found", "Scan not found")
    if scan.status != "completed":
        raise ApiError(404, "not_found", "Scan has not completed; no migration roadmap yet")
    return roadmap_for_scan(db, scan)
