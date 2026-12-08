"""Health and capability discovery."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import APP_NAME, SCANNER_VERSION, __version__
from ..config import get_settings
from ..crypto import engine
from ..db import get_db
from ..native.openssl import native
from ..store import get_app_settings

router = APIRouter(tags=["system"])

TLS_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "secp256r1", "secp384r1"]


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "time": datetime.now(UTC).isoformat()}


@router.get("/capabilities")
def capabilities(db: Session = Depends(get_db)) -> dict:
    s = get_settings()
    n = native()
    return {
        "app": {"name": APP_NAME, "version": __version__, "scanner_version": SCANNER_VERSION, "mode": s.mode},
        "processing": "server",
        "providers": engine.providers_info(),
        "algorithms": [
            {
                "id": a,
                "category": spec.category,
                "family": spec.family,
                "provider": engine.provider_for(a),
                "available": engine.is_available(a),
                "standard": spec.standard,
            }
            for a, spec in engine.SPECS.items()
        ],
        "tls": {
            "available": n.available,
            "openssl": n.version_text if n.available else None,
            "groups": TLS_GROUPS if n.available else [],
        },
        "limits": {
            "max_message_bytes": s.max_message_bytes,
            "max_file_bytes": s.max_file_bytes,
            "max_bench_iterations": s.max_bench_iterations,
            "scan_rate_per_minute": s.scan_rate_per_minute,
        },
        "features": {
            # The user's setting; get_app_settings already forces it off in public mode.
            "reveal_secrets": bool(get_app_settings(db)["reveal_secrets"]),
            "scan_history": not s.is_public,
            "demo_data": not s.is_public,
        },
    }
