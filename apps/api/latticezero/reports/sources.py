"""Thin lazy bridges to the scanner package (owned by the TLS workstream).

Imports happen inside the functions so this package loads even if the scanner is not installed yet, and
so tests can monkeypatch these three functions.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..models import Scan


def scan_dict(db: Session, scan: Scan) -> dict[str, Any]:
    from ..scanner.serialize import scan_to_dict

    return scan_to_dict(db, scan)


def roadmap(db: Session, scan: Scan) -> dict[str, Any]:
    from ..scanner.migration import roadmap_for_scan

    return roadmap_for_scan(db, scan)


def assessment(db: Session, scan: Scan) -> dict[str, Any]:
    from ..scanner.export import assessment_export

    return assessment_export(db, scan)
