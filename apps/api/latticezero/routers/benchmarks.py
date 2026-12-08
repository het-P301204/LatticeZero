"""Benchmark jobs: create, poll, cancel, export (docs/API.md "Benchmarks")."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..bench import runner as bench
from ..config import get_settings
from ..crypto import engine
from ..db import get_db
from ..errors import ApiError
from ..jobs import runner
from ..models import BenchmarkMeasurement, BenchmarkRun
from ..reports.export import iso, to_csv, to_json
from ..security import rate_limit
from ..store import log_activity

router = APIRouter(prefix="/benchmarks", tags=["benchmarks"])
DB = Annotated[Session, Depends(get_db)]

CSV_COLUMNS = [
    "run_id",
    "category",
    "algorithm",
    "provider",
    "operation",
    "unit",
    "n",
    "min",
    "max",
    "mean",
    "median",
    "stdev",
    "p95",
    "throughput_mib_s",
]


class BenchmarkRequest(BaseModel):
    category: Literal["kem", "signature", "symmetric", "key_agreement", "tls"]
    algorithms: list[str] = Field(min_length=1, max_length=24)
    iterations: int = Field(ge=1, le=500)
    warmup: int = Field(default=3, ge=0, le=50)
    payload_bytes: int | None = Field(default=None, ge=16, le=16 * 1024 * 1024)


def detail(db: Session, run: BenchmarkRun) -> dict:
    rows = db.scalars(
        select(BenchmarkMeasurement)
        .where(BenchmarkMeasurement.run_id == run.id)
        .order_by(BenchmarkMeasurement.id)
    ).all()
    res = run.result or {}
    body = {
        "id": run.id,
        "status": run.status,
        "progress": run.progress,
        "category": run.category,
        "algorithms": run.algorithms,
        "config": run.config,
        "created_at": iso(run.created_at),
        "finished_at": iso(run.finished_at),
        "error": run.error,
        "is_demo": run.is_demo,
        "environment": run.environment or {},
        "results": [
            {
                "algorithm": m.algorithm,
                "provider": m.provider,
                "operation": m.operation,
                "stats": m.stats,
                "unit": m.unit,
                "samples": m.samples,
                "throughput_mib_s": m.throughput_mib_s,
            }
            for m in rows
        ],
        "sizes": res.get("sizes", []),
        "reference_sizes": res.get("reference_sizes", []),
        "notes": res.get("notes") or [bench.MEMORY_NOTE],
    }
    if res.get("tls_summary"):
        body["tls_summary"] = res["tls_summary"]
    return body


def _get(db: Session, run_id: str) -> BenchmarkRun:
    run = db.get(BenchmarkRun, run_id)
    if run is None:
        raise ApiError(404, "not_found", "Benchmark run not found")
    return run


def csv_rows(d: dict) -> list[dict]:
    rows = []
    for r in d["results"]:
        s = r["stats"]
        rows.append(
            {
                "run_id": d["id"],
                "category": d["category"],
                "algorithm": r["algorithm"],
                "provider": r["provider"],
                "operation": r["operation"],
                "unit": r["unit"],
                **{k: s.get(k) for k in ("n", "min", "max", "mean", "median", "stdev", "p95")},
                "throughput_mib_s": r["throughput_mib_s"],
            }
        )
    return rows


@router.post("", status_code=202, dependencies=[Depends(rate_limit("benchmark", 20))])
def create_benchmark(req: BenchmarkRequest, db: DB) -> dict:
    allowed = bench.CATEGORIES[req.category]
    bad = [a for a in req.algorithms if a not in allowed]
    if bad:
        raise ApiError(
            400,
            "unsupported_algorithm",
            f"Unsupported algorithm(s) for category {req.category}: {', '.join(bad[:5])[:120]}",
            {"allowed": allowed},
        )
    if req.category in ("kem", "signature", "key_agreement"):
        missing = [a for a in req.algorithms if not engine.is_available(a)]
        if missing:
            raise ApiError(503, "engine_unavailable", f"Not available on this host: {', '.join(missing)}")
    cfg, requested = bench.normalise_config(
        req.category, req.algorithms, req.iterations, req.warmup, req.payload_bytes
    )
    run = bench.create_run(db, cfg, requested)
    try:
        runner("benchmarks").submit(run.id, bench.make_job(run.id), bench.job_timeout_s(cfg))
    except ApiError:
        db.delete(run)
        db.commit()
        raise
    log_activity(
        db, "benchmark", f"{req.category} benchmark started ({len(cfg.algorithms)} algorithms)", run.id
    )
    return {"id": run.id, "status": run.status}


@router.get("")
def list_benchmarks(
    db: DB, limit: Annotated[int, Query(ge=1, le=100)] = 20, offset: Annotated[int, Query(ge=0)] = 0
) -> dict:
    if get_settings().is_public:
        return {"items": [], "total": 0}
    total = db.scalar(select(func.count()).select_from(BenchmarkRun)) or 0
    runs = db.scalars(
        select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc()).limit(limit).offset(offset)
    )
    return {
        "items": [
            {
                "id": r.id,
                "category": r.category,
                "algorithms": r.algorithms,
                "status": r.status,
                "created_at": iso(r.created_at),
                "is_demo": r.is_demo,
            }
            for r in runs
        ],
        "total": total,
    }


@router.get("/{run_id}")
def get_benchmark(run_id: str, db: DB) -> dict:
    return detail(db, _get(db, run_id))


@router.post("/{run_id}/cancel")
def cancel_benchmark(run_id: str, db: DB) -> dict:
    run = _get(db, run_id)
    if run.status in ("queued", "running"):
        live = runner("benchmarks").cancel(run.id)
        # Orphaned (e.g. server restarted) or not started yet: record it now. A queued job checks
        # the status before it starts and skips a cancelled run.
        if not live or run.status == "queued":
            run.status = "cancelled"
            run.finished_at = run.finished_at or datetime.now(UTC)
            db.commit()
    db.refresh(run)
    return {"id": run.id, "status": run.status}


@router.get("/{run_id}/export")
def export_benchmark(run_id: str, db: DB, format: Literal["json", "csv"] = "json") -> Response:
    d = detail(db, _get(db, run_id))
    name = f"latticezero-benchmark-{run_id[:8]}"
    if format == "csv":
        return Response(
            to_csv(CSV_COLUMNS, csv_rows(d)),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}.csv"'},
        )
    return Response(
        to_json(d),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{name}.json"'},
    )
