"""Key encapsulation lab (FIPS 203 ML-KEM): keygen, encapsulate, decapsulate.

Stateless: generated private keys are returned to the caller and never stored. Shared secrets are only
returned when the caller asks *and* the deployment allows it (local mode + ``reveal_secrets``).
"""

from __future__ import annotations

import base64
import binascii
import time
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..crypto import engine
from ..db import get_db
from ..errors import ApiError
from ..store import get_app_settings, log_activity

router = APIRouter(prefix="/kem", tags=["kem"])

DB = Annotated[Session, Depends(get_db)]

MAX_PEM_CHARS = 64 * 1024


def ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


def check_algorithm(algorithm: str, allowed: list[str], kind: str) -> str:
    if algorithm not in allowed:
        raise ApiError(400, "unsupported_algorithm", f"Unsupported {kind} algorithm",
                       {"supported": allowed})
    return algorithm


def reveal_allowed(db: Session, requested: bool | None) -> bool:
    return bool(requested) and bool(get_app_settings(db)["reveal_secrets"])


class KemKeygenIn(BaseModel):
    algorithm: str | None = Field(None, max_length=64, json_schema_extra={"enum": engine.KEM_ALGORITHMS})


class EncapsulateIn(BaseModel):
    public_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    reveal_secret: bool = False


class DecapsulateIn(BaseModel):
    private_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    ciphertext_b64: str = Field(max_length=8192)
    reveal_secret: bool = False


@router.post("/keygen")
def keygen(db: DB, body: KemKeygenIn | None = None) -> dict:
    alg = (body.algorithm if body else None) or get_app_settings(db)["default_kem"]
    check_algorithm(alg, engine.KEM_ALGORITHMS, "KEM")
    t0 = time.perf_counter()
    key = engine.kem_generate(alg)
    t_keygen = ms(t0)
    pub = key.public_key()
    raw = pub.raw()
    spec = engine.SPECS[alg]
    log_activity(db, "crypto", f"{alg} keygen")
    return {
        "algorithm": alg,
        "provider": key.provider,
        "public_key_pem": pub.pem().decode("ascii"),
        "private_key_pem": key.pem().decode("ascii"),
        "public_key_b64": base64.b64encode(raw).decode("ascii"),
        "fingerprint": engine.fingerprint(raw),
        "sizes": {
            "public_key": len(raw),
            "private_key": spec.private_key,  # FIPS 203 expanded decapsulation-key size
            "ciphertext": spec.ciphertext,
            "shared_secret": spec.shared_secret,
        },
        "timing_ms": {"keygen": t_keygen},
    }


@router.post("/encapsulate")
def encapsulate(body: EncapsulateIn, db: DB) -> dict:
    pub = engine.load_kem_public(body.public_key_pem)
    t0 = time.perf_counter()
    ciphertext, secret = pub.encapsulate()
    t_encap = ms(t0)
    reveal = reveal_allowed(db, body.reveal_secret)
    log_activity(db, "crypto", f"{pub.algorithm} encapsulate")
    return {
        "algorithm": pub.algorithm,
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "secret_fingerprint": engine.secret_fingerprint(secret),
        "shared_secret_b64": base64.b64encode(secret).decode("ascii") if reveal else None,
        "sizes": {"ciphertext": len(ciphertext), "shared_secret": len(secret)},
        "timing_ms": {"encapsulate": t_encap},
    }


@router.post("/decapsulate")
def decapsulate(body: DecapsulateIn, db: DB) -> dict:
    key = engine.load_kem_private(body.private_key_pem)
    try:
        ciphertext = base64.b64decode("".join(body.ciphertext_b64.split()), validate=True)
    except (binascii.Error, ValueError):
        raise engine.InvalidCiphertextError("ciphertext_b64 is not valid base64") from None
    engine.check_kem_ciphertext(key.algorithm, ciphertext)
    t0 = time.perf_counter()
    secret = key.decapsulate(ciphertext)
    t_decap = ms(t0)
    reveal = reveal_allowed(db, body.reveal_secret)
    log_activity(db, "crypto", f"{key.algorithm} decapsulate")
    return {
        "algorithm": key.algorithm,
        "secret_fingerprint": engine.secret_fingerprint(secret),
        "shared_secret_b64": base64.b64encode(secret).decode("ascii") if reveal else None,
        "timing_ms": {"decapsulate": t_decap},
    }
