"""Uniform JSON error envelope: ``{"error": {"code", "message", "details"?}}``.

Validation errors are sanitised: request input values are never echoed back (they may contain
private keys or plaintext).
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .crypto.engine import CryptoError
from .native.openssl import NativeUnavailable

log = logging.getLogger("latticezero")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: dict | None = None,
                 headers: dict | None = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.details, self.headers = details, headers


def error_body(code: str, message: str, details: dict | None = None) -> dict:
    body: dict = {"code": code, "message": message}
    if details:
        body["details"] = details
    return {"error": body}


_CRYPTO_STATUS = {"unsupported_algorithm": 400, "invalid_key": 400, "invalid_ciphertext": 400,
                  "authentication_failed": 400}

_HTTP_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
               405: "method_not_allowed", 409: "conflict", 413: "payload_too_large",
               415: "unsupported_media_type", 429: "rate_limited", 503: "unavailable"}


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(_: Request, exc: ApiError):
        return JSONResponse(error_body(exc.code, exc.message, exc.details), exc.status, headers=exc.headers)

    @app.exception_handler(CryptoError)
    async def _crypto(_: Request, exc: CryptoError):
        return JSONResponse(error_body(exc.code, str(exc)), _CRYPTO_STATUS.get(exc.code, 400))

    @app.exception_handler(NativeUnavailable)
    async def _native(_: Request, exc: NativeUnavailable):
        return JSONResponse(error_body("engine_unavailable", str(exc)), 503)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        fields = [
            {
                "loc": [str(p) for p in e.get("loc", ())],
                "message": e.get("msg", "invalid"),
                "type": e.get("type"),
            }
            for e in exc.errors()
        ]
        body = error_body("validation_error", "Request validation failed", {"fields": fields})
        return JSONResponse(body, 422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        code = _HTTP_CODES.get(exc.status_code, "error")
        msg = exc.detail if isinstance(exc.detail, str) else code.replace("_", " ")
        return JSONResponse(error_body(code, msg), exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):  # pragma: no cover - defensive
        log.error("Unhandled error: %s", type(exc).__name__)
        return JSONResponse(error_body("internal_error", "Unexpected server error"), 500)
