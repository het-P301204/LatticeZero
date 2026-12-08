"""Algorithm Explorer reference library, served from ``data/algorithms.json``."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter

from ..errors import ApiError

router = APIRouter(prefix="/algorithms", tags=["algorithms"])

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "algorithms.json"


@lru_cache(maxsize=1)
def load_algorithms() -> list[dict]:
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


@router.get("")
def list_algorithms() -> list[dict]:
    return load_algorithms()


@router.get("/{algorithm_id}")
def get_algorithm(algorithm_id: str) -> dict:
    wanted = algorithm_id.lower()
    for entry in load_algorithms():
        if entry["id"].lower() == wanted:
            return entry
    raise ApiError(404, "not_found", "Algorithm not found")
