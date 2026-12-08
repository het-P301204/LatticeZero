"""File encryption lab (multipart/form-data): ``.lzero`` packages for files (docs/FORMATS.md).

Uploads are held in memory only (bounded by ``max_request_bytes`` in the hardening middleware and by
``max_file_bytes`` here); plaintext is never written to disk. Uploaded files are opaque bytes: they are
never executed, extracted or interpreted, and decrypted output is always served as
``application/octet-stream`` with a sanitised attachment filename.
"""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import dataclass, field
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from ..config import get_settings
from ..crypto import engine, package
from ..errors import ApiError
from ..store import log_activity
from .encryption import too_large
from .kem import DB, MAX_PEM_CHARS

router = APIRouter(prefix="/files", tags=["files"])


# ----------------------------------------------------------------------------------------------
# Multipart helpers (shared with routers.signatures)
# ----------------------------------------------------------------------------------------------


class _InMemoryMultiPartParser(MultiPartParser):
    # Starlette spools file parts above 1 MiB to a temporary file on disk. Keep everything in memory;
    # the request body itself is bounded by HardeningMiddleware (max_request_bytes).
    spool_max_size = sys.maxsize


@dataclass
class Form:
    files: dict[str, tuple[bytes, str | None, str | None]] = field(default_factory=dict)  # data, name, type
    fields: dict[str, str] = field(default_factory=dict)


def missing(*names: str) -> RequestValidationError:
    return RequestValidationError(
        [{"loc": ("body", n), "msg": "Field required", "type": "missing"} for n in names]
    )


async def read_form(request: Request, *, file_fields: dict[str, int], text_fields: dict[str, int]) -> Form:
    """Parse a multipart body in memory. ``file_fields``/``text_fields`` map field name -> byte limit.
    A text field may also arrive as a file part (e.g. a PEM file) and vice versa for small files."""
    ctype = request.headers.get("content-type", "")
    if not ctype.lower().startswith("multipart/form-data"):
        raise ApiError(415, "unsupported_media_type", "Expected multipart/form-data")
    parser = _InMemoryMultiPartParser(
        request.headers, request.stream(),
        max_files=len(file_fields) + len(text_fields), max_fields=len(file_fields) + len(text_fields),
        max_part_size=max(text_fields.values(), default=64 * 1024) + 1024,
    )
    try:
        form = await parser.parse()
    except MultiPartException:
        raise ApiError(400, "bad_request", "Malformed multipart/form-data body") from None
    out = Form()
    try:
        for name, value in form.multi_items():
            if name not in file_fields and name not in text_fields:
                continue  # ignore unknown parts
            if isinstance(value, UploadFile):
                await value.seek(0)
                limit = file_fields.get(name, text_fields.get(name, 0))
                data = await value.read(limit + 1)
                if len(data) > limit:
                    raise too_large(limit, f"Field '{name}'")
                if name in file_fields:
                    out.files[name] = (data, value.filename, value.content_type)
                else:
                    out.fields[name] = data.decode("utf-8", errors="replace")
            elif name in text_fields:
                if len(value.encode()) > text_fields[name]:
                    raise too_large(text_fields[name], f"Field '{name}'")
                out.fields[name] = value
            else:
                raise RequestValidationError(
                    [{"loc": ("body", name), "msg": "Expected a file upload", "type": "value_error"}]
                )
    finally:
        await form.close()
    return out


def content_disposition(filename: str) -> str:
    """RFC 6266 attachment with ASCII fallback and RFC 8187 ``filename*``."""
    safe = package.sanitize_filename(filename)
    return (f'attachment; filename="{package.ascii_filename(safe)}"; '
            f"filename*=UTF-8''{quote(safe, safe='!#$&+-.^_`|~')}")


def result_header(result: dict) -> str:
    return base64.b64encode(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()).decode()


def require_parts(form: Form, files: tuple[str, ...] = (), fields: tuple[str, ...] = ()) -> None:
    absent = [n for n in files if n not in form.files] + [n for n in fields if n not in form.fields]
    if absent:
        raise missing(*absent)


def empty_file() -> RequestValidationError:
    return RequestValidationError(
        [{"loc": ("body", "file"), "msg": "The file is empty", "type": "value_error"}]
    )


def _package_limit(max_file: int) -> int:
    return package.max_package_bytes(max_file)


# ----------------------------------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------------------------------

_MULTIPART_DOC = {
    "encrypt": {"file": "binary", "public_key_pem": "string"},
    "decrypt": {"file": "binary", "private_key_pem": "string"},
    "inspect": {"file": "binary"},
}


def _openapi(kind: str) -> dict:
    props = {k: ({"type": "string", "format": "binary"} if v == "binary" else {"type": "string"})
             for k, v in _MULTIPART_DOC[kind].items()}
    return {"requestBody": {"required": True, "content": {"multipart/form-data": {
        "schema": {"type": "object", "properties": props, "required": list(props)}}}}}


@router.post("/encrypt", openapi_extra=_openapi("encrypt"),
             response_class=Response, responses={200: {"content": {"application/octet-stream": {}}}})
async def encrypt_file(request: Request, db: DB) -> Response:
    limit = get_settings().max_file_bytes
    form = await read_form(request, file_fields={"file": limit},
                           text_fields={"public_key_pem": MAX_PEM_CHARS})
    require_parts(form, files=("file",), fields=("public_key_pem",))
    data, name, ctype = form.files["file"]
    pem = form.fields["public_key_pem"]
    if not data:
        raise empty_file()

    def work() -> tuple[bytes, dict]:
        pub = engine.load_kem_public(pem)
        meta = package.file_metadata(name, ctype, data)
        sealed = package.seal(pub, data, meta)
        log_activity(db, "crypto", f"{pub.algorithm} encrypt file")
        return sealed.data, {
            "algorithm": pub.algorithm,
            "original_name": meta["original_name"],
            "original_size": meta["original_size"],
            "package_size": len(sealed.data),
            "sha256": meta["sha256"],
            "timing_ms": sealed.timing_ms,
        }

    body, result = await run_in_threadpool(work)
    return Response(body, media_type="application/octet-stream", headers={
        "Content-Disposition": content_disposition(result["original_name"] + ".lzero"),
        "X-LZ-Result": result_header(result),
    })


@router.post("/decrypt", openapi_extra=_openapi("decrypt"),
             response_class=Response, responses={200: {"content": {"application/octet-stream": {}}}})
async def decrypt_file(request: Request, db: DB) -> Response:
    limit = get_settings().max_file_bytes
    form = await read_form(request, file_fields={"file": _package_limit(limit)},
                           text_fields={"private_key_pem": MAX_PEM_CHARS})
    require_parts(form, files=("file",), fields=("private_key_pem",))
    data = form.files["file"][0]
    pem = form.fields["private_key_pem"]

    def work() -> tuple[bytes, dict]:
        key = engine.load_kem_private(pem)
        try:
            opened = package.open_package(key, data, limit, expected_type="file")
        except package.PackageTooLarge:
            raise too_large(limit, "File") from None
        meta = opened.header.metadata
        log_activity(db, "crypto", f"{opened.header.kem} decrypt file")
        return opened.plaintext, {
            "algorithm": opened.header.kem,
            "original_name": package.sanitize_filename(meta["original_name"]),
            "original_size": meta["original_size"],
            "sha256": meta["sha256"],
            "integrity_verified": True,
            "timing_ms": opened.timing_ms,
        }

    body, result = await run_in_threadpool(work)
    return Response(body, media_type="application/octet-stream", headers={
        "Content-Disposition": content_disposition(result["original_name"]),
        "X-LZ-Result": result_header(result),
    })


@router.post("/inspect", openapi_extra=_openapi("inspect"))
async def inspect_file(request: Request) -> dict:
    limit = get_settings().max_file_bytes
    form = await read_form(request, file_fields={"file": _package_limit(limit)}, text_fields={})
    require_parts(form, files=("file",))
    data = form.files["file"][0]
    try:
        pkg = await run_in_threadpool(package.parse, data, limit)
    except package.PackageTooLarge:
        raise too_large(limit, "File") from None
    h = pkg.header
    return {
        "version": h.version,
        "algorithm": h.kem,
        "kdf": h.kdf,
        "aead": h.aead,
        "kem_ciphertext_size": len(h.kem_ciphertext),
        "salt_b64": base64.b64encode(h.salt).decode("ascii"),
        "nonce_b64": base64.b64encode(h.nonce).decode("ascii"),
        "metadata": h.metadata,  # NOT authenticated: inspection uses no key
        "payload_size": h.payload_size,
        "header_size": h.header_size,
        "total_size": h.total_size,
    }
