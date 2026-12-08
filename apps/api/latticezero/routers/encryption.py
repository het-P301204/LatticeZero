"""Message encryption lab: ML-KEM + HKDF-SHA-384 + AES-256-GCM in the ``.lzero`` format (docs/FORMATS.md)."""

from __future__ import annotations

import base64

from fastapi import APIRouter
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field

from ..config import get_settings
from ..crypto import engine, package
from ..errors import ApiError
from ..store import log_activity
from .kem import DB, MAX_PEM_CHARS

router = APIRouter(prefix="/encryption", tags=["encryption"])


class EncryptIn(BaseModel):
    public_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    plaintext: str = Field(min_length=1, description="UTF-8 text, at most limits.max_message_bytes bytes")


class DecryptIn(BaseModel):
    private_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    package: str = Field(min_length=1, description="Armored LATTICEZERO MESSAGE block or base64")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def too_large(limit: int, what: str) -> ApiError:
    return ApiError(413, "payload_too_large", f"{what} exceeds the {limit}-byte limit", {"limit": limit})


@router.post("/encrypt")
def encrypt(body: EncryptIn, db: DB) -> dict:
    limit = get_settings().max_message_bytes
    try:
        plaintext = body.plaintext.encode("utf-8")
    except UnicodeEncodeError:
        raise RequestValidationError([{"loc": ("body", "plaintext"), "type": "string_unicode",
                                       "msg": "Plaintext must be valid Unicode text"}]) from None
    if len(plaintext) > limit:
        raise too_large(limit, "Message")
    pub = engine.load_kem_public(body.public_key_pem)
    sealed = package.seal(pub, plaintext, package.message_metadata())
    pkg, h = sealed.package, sealed.package.header
    log_activity(db, "crypto", f"{h.kem} encrypt message")
    return {
        "algorithm": h.kem,
        "kdf": h.kdf,
        "aead": h.aead,
        "package_b64": _b64(sealed.data),
        "armored": package.armor(sealed.data),
        "fields": {
            "version": h.version,
            "kem_ciphertext_b64": _b64(h.kem_ciphertext),
            "salt_b64": _b64(h.salt),
            "nonce_b64": _b64(h.nonce),
            "metadata": h.metadata,
            "ciphertext_b64": _b64(pkg.ciphertext),
            "tag_b64": _b64(pkg.tag),
        },
        "sizes": {
            "plaintext": len(plaintext),
            "kem_ciphertext": len(h.kem_ciphertext),
            "header": h.header_size,
            "package": len(sealed.data),
            "overhead": len(sealed.data) - len(plaintext),
        },
        "timing_ms": sealed.timing_ms,
    }


@router.post("/decrypt")
def decrypt(body: DecryptIn, db: DB) -> dict:
    limit = get_settings().max_message_bytes
    # Armored/base64 text of the largest acceptable package, with generous room for line breaks.
    if len(body.package) > (package.max_package_bytes(limit) * 4) // 3 * 2 + 1024:
        raise too_large(limit, "Message package")
    data = package.dearmor(body.package)
    key = engine.load_kem_private(body.private_key_pem)
    try:
        opened = package.open_package(key, data, limit, expected_type="message")
    except package.PackageTooLarge:
        raise too_large(limit, "Message") from None
    try:
        text = opened.plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise package.MalformedPackage("Decrypted message is not valid UTF-8 text") from None
    log_activity(db, "crypto", f"{opened.header.kem} decrypt message")
    return {
        "plaintext": text,
        "algorithm": opened.header.kem,
        "metadata": opened.header.metadata,
        "authenticated": True,
        "timing_ms": opened.timing_ms,
    }
