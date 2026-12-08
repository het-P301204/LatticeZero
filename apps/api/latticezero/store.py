"""Small persistence helpers shared by routers: app settings, activity log, retention purge."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import get_settings
from .crypto.engine import DEFAULT_KEM, DEFAULT_SIGNATURE
from .models import ActivityEvent, AppSetting, BenchmarkRun, Scan


def default_settings() -> dict[str, Any]:
    s = get_settings()
    return {
        "retention_days": s.retention_days,
        "persist_scan_history": True,
        "default_kem": DEFAULT_KEM,
        "default_signature": DEFAULT_SIGNATURE,
        "reveal_secrets": not s.is_public,
    }


def get_app_settings(db: Session) -> dict[str, Any]:
    values = default_settings()
    for row in db.scalars(select(AppSetting)):
        if row.key in values:
            values[row.key] = row.value
    if get_settings().is_public:
        values["reveal_secrets"] = False
    return values


def set_app_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    allowed = default_settings().keys()
    for key, value in updates.items():
        if key not in allowed:
            continue
        row = db.get(AppSetting, key)
        if row is None:
            db.add(AppSetting(key=key, value=value))
        else:
            row.value = value
    db.commit()
    return get_app_settings(db)


def log_activity(db: Session, kind: str, summary: str, ref_id: str | None = None,
                 is_demo: bool = False) -> None:
    """Record a non-sensitive event. Never pass key material, plaintext or file names of decrypted data."""
    db.add(ActivityEvent(kind=kind, summary=summary[:300], ref_id=ref_id, is_demo=is_demo))
    db.commit()


def purge_expired(db: Session) -> int:
    """Delete non-demo scans, benchmark runs and activity older than the retention period."""
    days = int(get_app_settings(db)["retention_days"])
    cutoff = datetime.now(UTC) - timedelta(days=days)
    n = 0
    for model in (Scan, BenchmarkRun):
        ids = list(db.scalars(select(model.id).where(model.created_at < cutoff, model.is_demo.is_(False))))
        for obj_id in ids:
            obj = db.get(model, obj_id)
            if obj is not None:
                db.delete(obj)
                n += 1
    db.execute(
        delete(ActivityEvent).where(ActivityEvent.created_at < cutoff, ActivityEvent.is_demo.is_(False))
    )
    db.commit()
    return n
