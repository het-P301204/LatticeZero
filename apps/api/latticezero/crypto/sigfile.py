"""``.lzsig`` detached signature document, version 1 (specification: docs/FORMATS.md).

A JSON object carrying a signature over the *raw message bytes* (pure ML-DSA / SLH-DSA with an empty
context, RSA-PSS-3072/SHA-256, ECDSA-P256/SHA-256 or Ed25519) plus descriptive fields. Only
``signature_b64`` is covered by cryptography; every other field is an unauthenticated claim that the
verifier checks for consistency (hash, size, algorithm, key fingerprint) but never trusts on its own.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass

from .engine import SIGNATURE_ALGORITHMS, CryptoError
from .package import sanitize_filename, utc_timestamp

FORMAT = "latticezero-signature"
VERSION = 1
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024  # largest supported (SLH-DSA-*-256f) is 49 856 bytes

_REQUIRED = frozenset({"format", "version", "algorithm", "signature_b64", "message_sha256", "message_size",
                       "public_key_fingerprint", "created_at"})
_OPTIONAL = frozenset({"file_name"})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
_B64 = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")


class MalformedSignature(CryptoError):
    code = "malformed_signature"


@dataclass(frozen=True)
class SignatureFile:
    algorithm: str
    signature: bytes
    message_sha256: str
    message_size: int
    public_key_fingerprint: str
    created_at: str
    file_name: str | None = None


def build(algorithm: str, signature: bytes, message: bytes, public_key_fingerprint: str,
          file_name: str | None = None, created_at: str | None = None) -> dict:
    doc = {
        "format": FORMAT,
        "version": VERSION,
        "algorithm": algorithm,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "message_sha256": hashlib.sha256(message).hexdigest(),
        "message_size": len(message),
        "public_key_fingerprint": public_key_fingerprint,
        "created_at": created_at or utc_timestamp(),
    }
    if file_name is not None:
        doc["file_name"] = sanitize_filename(file_name)
    return doc


def dumps(doc: dict) -> bytes:
    """Serialised ``.lzsig`` file (UTF-8 JSON, 2-space indent, trailing newline)."""
    return json.dumps(doc, indent=2, ensure_ascii=False).encode() + b"\n"


def decode_signature_b64(value: object) -> bytes:
    """Strict standard base64 (no whitespace, correct padding), bounded size."""
    if not isinstance(value, str) or not value or len(value) > (MAX_SIGNATURE_BYTES * 4) // 3 + 4:
        raise MalformedSignature("signature_b64 must be a non-empty base64 string")
    if not _B64.match(value):
        raise MalformedSignature("signature_b64 is not valid base64")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise MalformedSignature("signature_b64 is not valid base64") from None


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise MalformedSignature("Signature file contains duplicate keys")
        out[k] = v
    return out


def loads(data: bytes) -> dict:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise MalformedSignature("Signature file is too large")
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=_reject_duplicates)
    except MalformedSignature:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise MalformedSignature("Signature file is not valid UTF-8 JSON") from None


def parse(doc: object) -> SignatureFile:
    """Validate a decoded ``.lzsig`` object. Raises :class:`MalformedSignature`."""
    if not isinstance(doc, dict):
        raise MalformedSignature("Signature file must be a JSON object")
    keys = set(doc)
    if not keys >= _REQUIRED or keys - _REQUIRED - _OPTIONAL:
        raise MalformedSignature("Signature file has missing or unexpected fields")
    if doc["format"] != FORMAT:
        raise MalformedSignature("Not a LatticeZero signature file")
    v = doc["version"]
    if not isinstance(v, int) or isinstance(v, bool) or v != VERSION:
        raise MalformedSignature("Unsupported signature file version")
    if doc["algorithm"] not in SIGNATURE_ALGORITHMS:
        raise MalformedSignature("Signature file names an unsupported algorithm")
    signature = decode_signature_b64(doc["signature_b64"])
    for k in ("message_sha256", "public_key_fingerprint"):
        if not isinstance(doc[k], str) or not _HEX64.match(doc[k]):
            raise MalformedSignature(f"{k} must be 64 lowercase hex characters")
    size = doc["message_size"]
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise MalformedSignature("message_size must be a non-negative integer")
    if not isinstance(doc["created_at"], str) or not _TIMESTAMP.match(doc["created_at"]):
        raise MalformedSignature("created_at must be an ISO-8601 timestamp")
    name = doc.get("file_name")
    if name is not None and (not isinstance(name, str) or len(name) > 255):
        raise MalformedSignature("file_name must be a string of at most 255 characters")
    return SignatureFile(
        algorithm=doc["algorithm"],
        signature=signature,
        message_sha256=doc["message_sha256"],
        message_size=size,
        public_key_fingerprint=doc["public_key_fingerprint"],
        created_at=doc["created_at"],
        file_name=sanitize_filename(name) if name is not None else None,
    )
