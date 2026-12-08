"""FastAPI application factory. Run: ``uvicorn latticezero.main:app --host 127.0.0.1 --port 8000``."""

from __future__ import annotations

import importlib
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import APP_NAME, __version__, errors
from .config import get_settings
from .db import SessionLocal, init_db
from .jobs import shutdown_all
from .security import HardeningMiddleware
from .store import purge_expired

log = logging.getLogger("latticezero")

# Each module exposes ``router``; owned by the respective workstream (docs/ARCHITECTURE.md §3).
ROUTER_MODULES = [
    "system", "algorithms", "kem", "encryption", "files", "signatures", "tls_lab",
    "scans", "readiness", "migration", "benchmarks", "reports", "dashboard", "settings", "demo",
]


def _fail_interrupted_jobs() -> None:
    """Jobs live in-process; anything still queued/running at startup was interrupted by a restart."""
    from sqlalchemy import update

    from .models import BenchmarkRun, Scan, utcnow

    msg = "Interrupted: the server restarted before this job finished."
    with SessionLocal() as db:
        for model in (Scan, BenchmarkRun):
            db.execute(
                update(model)
                .where(model.status.in_(("queued", "running")))
                .values(status="failed", error=msg, finished_at=utcnow())
            )
        db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    _fail_interrupted_jobs()
    with SessionLocal() as db:
        purged = purge_expired(db)
        if purged:
            log.info("Retention purge removed %d records", purged)
    yield
    shutdown_all()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title=f"{APP_NAME} API",
        version=__version__,
        description=(
            "Post-quantum cryptography lab, benchmarking and TLS quantum-readiness assessment engine."
        ),
        docs_url="/api/docs" if not s.is_public else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if not s.is_public else None,
        lifespan=lifespan,
    )
    errors.install(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type"],
        expose_headers=["X-LZ-Result", "Content-Disposition"],
        max_age=600,
    )
    app.add_middleware(HardeningMiddleware)
    for name in ROUTER_MODULES:
        module = importlib.import_module(f".routers.{name}", __package__)
        app.include_router(module.router, prefix="/api/v1")
    return app


app = create_app()
