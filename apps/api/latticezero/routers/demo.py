"""Demo data (docs/API.md "demo"): synthetic, clearly-marked scans; seeding disabled in public mode (D10)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..scanner.demo import delete_demo, seed_demo
from ..security import require_local_mode

router = APIRouter(prefix="/demo", tags=["demo"])


@router.post("/seed")
def seed(db: Session = Depends(get_db)) -> dict:
    require_local_mode("Demo data seeding")
    return {"seeded": seed_demo(db)}


@router.delete("")
def remove(db: Session = Depends(get_db)) -> dict:
    require_local_mode("Demo data removal")
    return {"deleted": delete_demo(db)}
