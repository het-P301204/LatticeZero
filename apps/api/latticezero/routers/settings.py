"""Application settings (docs/API.md "Dashboard, settings, demo, explorer")."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt
from sqlalchemy.orm import Session

from ..crypto import engine
from ..db import get_db
from ..security import require_local_mode
from ..store import get_app_settings, log_activity, purge_expired, set_app_settings

router = APIRouter(prefix="/settings", tags=["settings"])
DB = Annotated[Session, Depends(get_db)]

KemId = Literal["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SigId = Literal[tuple(engine.SIGNATURE_ALGORITHMS)]  # type: ignore[valid-type]


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retention_days: StrictInt | None = Field(default=None, ge=1, le=3650)
    persist_scan_history: StrictBool | None = None
    default_kem: KemId | None = None
    default_signature: SigId | None = None
    reveal_secrets: StrictBool | None = None


@router.get("")
def read_settings(db: DB) -> dict:
    return get_app_settings(db)


@router.put("")
def update_settings(body: SettingsUpdate, db: DB) -> dict:
    require_local_mode("Changing settings")
    before = get_app_settings(db)
    updates = body.model_dump(exclude_none=True)
    result = set_app_settings(db, updates)
    if result["retention_days"] != before["retention_days"]:
        purge_expired(db)
    log_activity(db, "settings", "Settings updated")
    return result
