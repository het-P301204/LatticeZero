"""Short-lived, server-signed attestations of results the API computed itself.

A report that says "this signature is valid" must not be mintable by sending ``valid: true``.
``/signatures/verify`` returns an attestation over its own result; the PDF endpoint accepts
only that token and takes every fact from the signed payload.

The HMAC-SHA-256 key is random per process and held only in memory (never logged or stored),
so tokens stop working when the API restarts; the user simply verifies again.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

from .errors import ApiError

_KEY = secrets.token_bytes(32)
_PURPOSE = b"LatticeZero/v1/attestation/"
MAX_AGE_S = 3600
MAX_TOKEN_CHARS = 4096


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(kind: str, payload: bytes) -> bytes:
    return hmac.new(_KEY, _PURPOSE + kind.encode() + b"\x00" + payload, hashlib.sha256).digest()


def issue(kind: str, facts: dict) -> str:
    """Token over ``facts`` plus the issue time (epoch seconds)."""
    body = json.dumps({**facts, "issued_at": int(time.time())}, sort_keys=True,
                      separators=(",", ":")).encode()
    return f"{_b64(body)}.{_b64(_mac(kind, body))}"


def verify(kind: str, token: str) -> dict:
    """The signed facts, or ApiError if the token is malformed, forged or expired."""
    bad = ApiError(400, "invalid_attestation",
                   "This verification result could not be confirmed. Verify the signature again.")
    try:
        body_b64, mac_b64 = token.split(".")
        body, mac = _unb64(body_b64), _unb64(mac_b64)
    except ValueError as exc:
        raise bad from exc
    if not hmac.compare_digest(mac, _mac(kind, body)):
        raise bad
    try:
        facts = json.loads(body)
    except ValueError as exc:
        raise bad from exc
    issued = facts.get("issued_at")
    if not isinstance(issued, int) or not 0 <= time.time() - issued <= MAX_AGE_S:
        raise ApiError(400, "attestation_expired",
                       "This verification result is more than an hour old. Verify the signature again.")
    return facts
