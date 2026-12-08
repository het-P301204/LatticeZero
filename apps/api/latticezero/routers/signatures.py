"""Digital signature lab: FIPS 204 ML-DSA, FIPS 205 SLH-DSA and classical RSA-PSS / ECDSA / Ed25519.

Signatures are computed over the raw message bytes (pure ML-DSA / SLH-DSA, empty context) and packaged
as ``.lzsig`` documents (docs/FORMATS.md). ``/sign`` and ``/verify`` accept JSON or multipart bodies.
"""

from __future__ import annotations

import hashlib
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ValidationError

from .. import attest
from ..config import get_settings
from ..crypto import engine, sigfile
from ..errors import ApiError
from ..security import rate_limit
from ..store import get_app_settings, log_activity
from .encryption import too_large
from .files import empty_file, read_form, require_parts
from .kem import DB, MAX_PEM_CHARS, check_algorithm, ms

router = APIRouter(prefix="/signatures", tags=["signatures"])

# Nominal signature sizes for classical algorithms (PQC sizes come from FIPS 204/205 tables).
# ECDSA-P256 DER signatures are at most 72 bytes (usually 70-72).
_CLASSICAL_SIG_SIZE = {"RSA-PSS-3072": 384, "ECDSA-P256": 72, "Ed25519": 64}
_DEFAULT_COMPARE = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f",
                    "RSA-PSS-3072", "ECDSA-P256", "Ed25519"]
MAX_COMPARE = 8
COMPARE_BUDGET_S = 20.0
_COMPARE_MESSAGE = b"LatticeZero signature comparison message"


class SigKeygenIn(BaseModel):
    algorithm: str | None = Field(None, max_length=64,
                                  json_schema_extra={"enum": engine.SIGNATURE_ALGORITHMS})


class SignJson(BaseModel):
    private_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    message: str = Field(min_length=1)


class VerifyJson(BaseModel):
    public_key_pem: str = Field(max_length=MAX_PEM_CHARS)
    message: str = Field(min_length=1)
    signature_b64: str | None = Field(None, max_length=128 * 1024)
    signature_file: dict | None = None


class CompareIn(BaseModel):
    algorithms: list[str] | None = Field(None, min_length=1, max_length=MAX_COMPARE)
    message: str | None = Field(None, min_length=1)


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------


def _private_key_size(algorithm: str, key: engine.SigPrivateKey) -> int:
    """PQC: FIPS expanded private-key size. Classical: size of the raw private key encoding
    (Ed25519 / P-256 scalar: 32 bytes; RSA: PKCS#1 DER length measured from the key)."""
    spec = engine.SPECS[algorithm]
    if spec.family == "pqc":
        return spec.private_key
    k = serialization.load_pem_private_key(key.pem(), password=None)
    if isinstance(k, rsa.RSAPrivateKey):
        return len(k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    if isinstance(k, ec.EllipticCurvePrivateKey):
        return (k.curve.key_size + 7) // 8
    if isinstance(k, ed25519.Ed25519PrivateKey):
        return len(k.private_bytes_raw())
    raise engine.InvalidKeyError("Unsupported classical key")  # pragma: no cover


def _nominal_signature_size(algorithm: str) -> int:
    return engine.SPECS[algorithm].signature or _CLASSICAL_SIG_SIZE[algorithm]


def _utf8(value: str, field: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise RequestValidationError([{"loc": ("body", field), "msg": "Must be valid Unicode text",
                                       "type": "string_unicode"}]) from None


async def _json_body(request: Request, model: type[BaseModel]) -> BaseModel:
    raw = await request.body()
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise RequestValidationError(
            [{"loc": ("body",), "msg": "Invalid JSON body", "type": "json_invalid"}]
        ) from None
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        raise RequestValidationError(
            [{"loc": ("body", *e["loc"]), "msg": e["msg"], "type": e["type"]} for e in errors]
        ) from None


def _is_multipart(request: Request) -> bool:
    return request.headers.get("content-type", "").lower().startswith("multipart/form-data")


def _check_json_ctype(request: Request) -> None:
    ctype = request.headers.get("content-type", "application/json").lower()
    if not ctype.startswith("application/json"):
        raise ApiError(415, "unsupported_media_type", "Expected application/json or multipart/form-data")


def _openapi(json_model: type[BaseModel], multipart: dict[str, str]) -> dict:
    props = {k: ({"type": "string", "format": "binary"} if v == "binary" else {"type": "string"})
             for k, v in multipart.items()}
    return {"requestBody": {"required": True, "content": {
        "application/json": {"schema": json_model.model_json_schema()},
        "multipart/form-data": {"schema": {"type": "object", "properties": props, "required": list(props)}},
    }}}


# ----------------------------------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------------------------------


@router.post("/keygen", dependencies=[Depends(rate_limit("signature_keygen", 30))])
def keygen(db: DB, body: SigKeygenIn | None = None) -> dict:
    alg = (body.algorithm if body else None) or get_app_settings(db)["default_signature"]
    check_algorithm(alg, engine.SIGNATURE_ALGORITHMS, "signature")
    t0 = time.perf_counter()
    key = engine.sig_generate(alg)
    t_keygen = ms(t0)
    pub = key.public_key()
    raw = pub.raw()
    log_activity(db, "crypto", f"{alg} keygen")
    return {
        "algorithm": alg,
        "provider": key.provider,
        "public_key_pem": pub.pem().decode("ascii"),
        "private_key_pem": key.pem().decode("ascii"),
        "fingerprint": engine.fingerprint(raw),
        "sizes": {
            "public_key": len(raw),
            "private_key": _private_key_size(alg, key),
            "signature": _nominal_signature_size(alg),
        },
        "timing_ms": {"keygen": t_keygen},
    }


@router.post("/sign", dependencies=[Depends(rate_limit("signature_sign", 30))],
             openapi_extra=_openapi(SignJson, {"file": "binary", "private_key_pem": "string"}))
async def sign(request: Request, db: DB) -> dict:
    s = get_settings()
    file_name: str | None = None
    if _is_multipart(request):
        form = await read_form(request, file_fields={"file": s.max_file_bytes},
                               text_fields={"private_key_pem": MAX_PEM_CHARS})
        require_parts(form, files=("file",), fields=("private_key_pem",))
        message, file_name, _ = form.files["file"]
        file_name = file_name or "file"
        pem = form.fields["private_key_pem"]
        if not message:
            raise empty_file()
    else:
        _check_json_ctype(request)
        body = await _json_body(request, SignJson)
        message, pem = _utf8(body.message, "message"), body.private_key_pem
        if len(message) > s.max_message_bytes:
            raise too_large(s.max_message_bytes, "Message")

    def work() -> dict:
        key = engine.load_sig_private(pem)
        t0 = time.perf_counter()
        signature = key.sign(message)
        t_sign = ms(t0)
        fp = engine.fingerprint(key.public_key().raw())
        doc = sigfile.build(key.algorithm, signature, message, fp, file_name=file_name)
        log_activity(db, "crypto", f"{key.algorithm} sign")
        return {
            "algorithm": key.algorithm,
            "signature_b64": doc["signature_b64"],
            "signature_file": doc,
            "message_sha256": doc["message_sha256"],
            "sizes": {"message": len(message), "signature": len(signature)},
            "timing_ms": {"sign": t_sign},
        }

    return await run_in_threadpool(work)


def verify_message(pub: engine.SigPublicKey, message: bytes, signature: bytes,
                   doc: sigfile.SignatureFile | None) -> dict:
    """Validity requires the cryptographic signature AND (if a .lzsig is given) consistent claims."""
    digest = hashlib.sha256(message).hexdigest()
    fp = engine.fingerprint(pub.raw())
    t0 = time.perf_counter()
    crypto_ok = pub.verify(message, signature)
    t_verify = ms(t0)
    reason: str | None = None
    if doc is not None and doc.algorithm != pub.algorithm:
        reason = f"The signature file is for {doc.algorithm}, but the public key is {pub.algorithm}"
    elif doc is not None and doc.public_key_fingerprint != fp:
        reason = "The signature file was created for a different public key"
    elif doc is not None and (doc.message_sha256 != digest or doc.message_size != len(message)):
        reason = ("The document does not match the SHA-256 recorded in the signature file "
                  "(modified or wrong file)")
    elif not crypto_ok:
        reason = ("Signature verification failed: the document or signature was modified, "
                  "or the key does not match")
    return {
        "valid": crypto_ok and reason is None,
        "algorithm": pub.algorithm,
        "message_sha256": digest,
        "public_key_fingerprint": fp,
        "reason": reason,
        "timing_ms": {"verify": t_verify},
    }


@router.post("/verify", openapi_extra=_openapi(VerifyJson, {"file": "binary", "signature": "binary",
                                                             "public_key_pem": "string"}))
async def verify(request: Request, db: DB) -> dict:
    s = get_settings()
    doc: sigfile.SignatureFile | None = None
    if _is_multipart(request):
        form = await read_form(
            request,
            file_fields={"file": s.max_file_bytes, "signature": sigfile.MAX_DOCUMENT_BYTES},
            text_fields={"public_key_pem": MAX_PEM_CHARS},
        )
        require_parts(form, files=("file", "signature"), fields=("public_key_pem",))
        message = form.files["file"][0]
        pem = form.fields["public_key_pem"]
        if not message:
            raise empty_file()
        doc = sigfile.parse(sigfile.loads(form.files["signature"][0]))
        signature = doc.signature
    else:
        _check_json_ctype(request)
        body = await _json_body(request, VerifyJson)
        message, pem = _utf8(body.message, "message"), body.public_key_pem
        if len(message) > s.max_message_bytes:
            raise too_large(s.max_message_bytes, "Message")
        if (body.signature_b64 is None) == (body.signature_file is None):
            raise RequestValidationError([{"loc": ("body", "signature_b64"),
                                           "msg": "Provide exactly one of signature_b64 or signature_file",
                                           "type": "value_error"}])
        if body.signature_file is not None:
            doc = sigfile.parse(body.signature_file)
            signature = doc.signature
        else:
            signature = sigfile.decode_signature_b64(body.signature_b64)

    def work() -> dict:
        pub = engine.load_sig_public(pem)
        result = verify_message(pub, message, signature, doc)
        # Signed copy of this result, so a report of it cannot be forged by the client.
        result["attestation"] = attest.issue("signature-verification", {
            k: result[k] for k in ("valid", "algorithm", "message_sha256", "public_key_fingerprint",
                                   "reason", "timing_ms")
        })
        log_activity(db, "crypto", f"{pub.algorithm} verify")
        return result

    return await run_in_threadpool(work)


@router.post("/compare", dependencies=[Depends(rate_limit("signature_compare", 12))])
def compare(db: DB, body: CompareIn | None = None) -> dict:
    """One real keygen/sign/verify per algorithm. SLH-DSA 's' variants run only when requested."""
    algs = list(dict.fromkeys(body.algorithms)) if body and body.algorithms else list(_DEFAULT_COMPARE)
    for a in algs:
        check_algorithm(a, engine.SIGNATURE_ALGORITHMS, "signature")
    message = _utf8(body.message, "message") if body and body.message else _COMPARE_MESSAGE
    if len(message) > get_settings().max_message_bytes:
        raise too_large(get_settings().max_message_bytes, "Message")
    results = []
    started = time.perf_counter()
    for alg in algs:
        if time.perf_counter() - started > COMPARE_BUDGET_S:
            break  # runtime cap: remaining algorithms are omitted rather than estimated
        t0 = time.perf_counter()
        key = engine.sig_generate(alg)
        t_keygen = ms(t0)
        t0 = time.perf_counter()
        signature = key.sign(message)
        t_sign = ms(t0)
        pub = key.public_key()
        t0 = time.perf_counter()
        valid = pub.verify(message, signature)
        t_verify = ms(t0)
        results.append({
            "algorithm": alg,
            "family": engine.SPECS[alg].family,
            "provider": key.provider,
            "sizes": {"public_key": len(pub.raw()), "private_key": _private_key_size(alg, key),
                      "signature": len(signature)},
            "timing_ms": {"keygen": t_keygen, "sign": t_sign, "verify": t_verify},
            "valid": valid,
        })
    log_activity(db, "crypto", f"{', '.join(algs)} compare")
    return {"message_size": len(message), "results": results}
