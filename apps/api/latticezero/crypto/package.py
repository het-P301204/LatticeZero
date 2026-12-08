"""``.lzero`` KEM-DEM package format, version 1 (byte-level specification: docs/FORMATS.md).

    ML-KEM encapsulation -> HKDF-SHA-384(shared secret, random salt, domain-separated info)
    -> AES-256-GCM(key, random nonce, plaintext, AAD = entire header)

The same container carries text messages (``type: "message"``) and files (``type: "file"``).
Every package uses a fresh encapsulation, so every AES key is used exactly once.

Parsing is strict: magic, version, algorithm identifiers, every length field, the metadata schema and
its canonical encoding, and the exact total length are validated before any secret-key operation.
Structural problems raise :class:`MalformedPackage` (public information). Every failure that depends on
the secret key (decapsulation errors, AEAD tag mismatch, integrity mismatch after decryption) raises
the same generic :class:`AuthenticationFailed`, so callers cannot distinguish them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ..native.openssl import OpenSSLError
from . import engine
from .engine import AuthenticationFailed, CryptoError, InvalidCiphertextError, InvalidKeyError

MAGIC = b"\x89LZERO\r\n"
VERSION = 1

KEM_IDS: dict[str, int] = {"ML-KEM-512": 0x01, "ML-KEM-768": 0x02, "ML-KEM-1024": 0x03}
KDF_IDS: dict[str, int] = {"HKDF-SHA-384": 0x01}
AEAD_IDS: dict[str, int] = {"AES-256-GCM": 0x01}
KDF = "HKDF-SHA-384"
AEAD = "AES-256-GCM"

SALT_BYTES = 32
NONCE_BYTES = engine.GCM_NONCE_BYTES  # 12
TAG_BYTES = engine.GCM_TAG_BYTES  # 16
KEY_BYTES = 32
MIN_METADATA_BYTES = 2  # "{}"
MAX_METADATA_BYTES = 4096

# magic(8) version(1) kem_id(1) kdf_id(1) aead_id(1) kem_ct_len(u16) metadata_len(u16) payload_len(u64)
_FIXED = struct.Struct(">8sBBBBHHQ")
FIXED_BYTES = _FIXED.size  # 24
PREFIX_BYTES = FIXED_BYTES + SALT_BYTES + NONCE_BYTES  # 68: offset of the KEM ciphertext

INFO_PREFIX = b"LatticeZero/v1/lzero/"
ARMOR_BEGIN = "-----BEGIN LATTICEZERO MESSAGE-----"
ARMOR_END = "-----END LATTICEZERO MESSAGE-----"
ARMOR_LINE = 64

GENERIC_AUTH_FAILURE = "Decryption failed: wrong private key, or the package was modified"

_ID_TO_KEM = {v: k for k, v in KEM_IDS.items()}
_ID_TO_KDF = {v: k for k, v in KDF_IDS.items()}
_ID_TO_AEAD = {v: k for k, v in AEAD_IDS.items()}


class MalformedPackage(CryptoError):
    code = "malformed_package"


class PackageTooLarge(MalformedPackage):
    """The package declares a payload larger than the caller's limit (routers map this to HTTP 413)."""


# ----------------------------------------------------------------------------------------------
# Metadata
# ----------------------------------------------------------------------------------------------

_MESSAGE_KEYS = frozenset({"type", "created_at"})
_FILE_KEYS = frozenset({"type", "created_at", "original_name", "content_type", "original_size", "sha256"})
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MIME = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$")
_MAX_NAME_CHARS = 200
_MAX_SIZE = 2**53 - 1


def utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: dict) -> bytes:
    """Canonical encoding: sorted keys, no insignificant whitespace, UTF-8 (non-ASCII not escaped)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()


def message_metadata(created_at: str | None = None) -> dict:
    return {"type": "message", "created_at": created_at or utc_timestamp()}


def file_metadata(name: str | None, content_type: str | None, plaintext: bytes,
                  created_at: str | None = None) -> dict:
    return {
        "type": "file",
        "created_at": created_at or utc_timestamp(),
        "original_name": sanitize_filename(name),
        "content_type": normalize_content_type(content_type),
        "original_size": len(plaintext),
        "sha256": hashlib.sha256(plaintext).hexdigest(),
    }


def normalize_content_type(value: str | None) -> str:
    """Bare ``type/subtype`` (parameters dropped, lowercased) or ``application/octet-stream``."""
    if not value:
        return "application/octet-stream"
    base = value.split(";", 1)[0].strip().lower()
    return base if _MIME.match(base) else "application/octet-stream"


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_metadata(meta: object) -> dict:
    """Validate the v1 metadata schema (exact key set per type). Raises :class:`MalformedPackage`."""
    if not isinstance(meta, dict):
        raise MalformedPackage("Package metadata must be a JSON object")
    kind = meta.get("type")
    expected = {"message": _MESSAGE_KEYS, "file": _FILE_KEYS}.get(kind) if isinstance(kind, str) else None
    if expected is None:
        raise MalformedPackage("Package metadata has an unknown type")
    if set(meta) != expected:
        raise MalformedPackage(f"Package metadata for type '{kind}' has missing or unexpected fields")
    ts = meta["created_at"]
    if not isinstance(ts, str) or not _TIMESTAMP.match(ts):
        raise MalformedPackage("Package metadata created_at must be an ISO-8601 UTC timestamp")
    try:
        datetime.fromisoformat(ts)
    except ValueError as exc:
        raise MalformedPackage("Package metadata created_at is not a valid date") from exc
    if kind == "file":
        name = meta["original_name"]
        if (not isinstance(name, str) or not 1 <= len(name) <= 255
                or any(c in "/\\" or unicodedata.category(c) in ("Cc", "Cf") for c in name)):
            raise MalformedPackage("Package metadata original_name is invalid")
        if not isinstance(meta["content_type"], str) or not _MIME.match(meta["content_type"]):
            raise MalformedPackage("Package metadata content_type is invalid")
        if not _is_int(meta["original_size"]) or not 0 <= meta["original_size"] <= _MAX_SIZE:
            raise MalformedPackage("Package metadata original_size is invalid")
        if not isinstance(meta["sha256"], str) or not _HEX64.match(meta["sha256"]):
            raise MalformedPackage("Package metadata sha256 must be 64 lowercase hex characters")
    return meta


def encode_metadata(meta: dict) -> bytes:
    raw = canonical_json(validate_metadata(meta))
    if len(raw) > MAX_METADATA_BYTES:
        raise MalformedPackage(f"Package metadata exceeds {MAX_METADATA_BYTES} bytes")
    return raw


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise MalformedPackage("Package metadata contains duplicate keys")
        out[k] = v
    return out


def _reject_constant(_: str) -> None:
    raise MalformedPackage("Package metadata contains a non-finite number")


def decode_metadata(raw: bytes) -> dict:
    try:
        text = raw.decode("utf-8")
        meta = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, MalformedPackage):
            raise
        raise MalformedPackage("Package metadata is not valid UTF-8 JSON") from None
    validate_metadata(meta)
    if canonical_json(meta) != raw:
        raise MalformedPackage("Package metadata is not canonically encoded")
    return meta


# ----------------------------------------------------------------------------------------------
# File names
# ----------------------------------------------------------------------------------------------

_WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$", re.IGNORECASE)
_UNSAFE_CHARS = set('<>:"/\\|?*')


def sanitize_filename(name: str | None, default: str = "file") -> str:
    """Safe display / download name: basename only, no control or bidi-format characters, no
    Windows-reserved characters or device names, no leading dots, at most 200 characters."""
    if not name:
        return default
    name = unicodedata.normalize("NFC", str(name))
    name = re.split(r"[/\\]", name)[-1]
    cleaned = []
    for ch in name:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or ch in _UNSAFE_CHARS:
            continue
        cleaned.append(" " if cat == "Zs" else ch)
    name = re.sub(r"\s+", " ", "".join(cleaned)).strip().lstrip(".").strip().rstrip(". ")
    if len(name) > _MAX_NAME_CHARS:
        stem, dot, ext = name.rpartition(".")
        if dot and 0 < len(ext) <= 16 and stem:
            name = stem[: _MAX_NAME_CHARS - len(ext) - 1].rstrip(". ") + "." + ext
        else:
            name = name[:_MAX_NAME_CHARS].rstrip(". ")
    if _WINDOWS_RESERVED.match(name):
        name = "_" + name
    return name or default


def ascii_filename(name: str, default: str = "file") -> str:
    """ASCII-only fallback for the ``filename=`` Content-Disposition parameter."""
    folded = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    folded = re.sub(r"[^A-Za-z0-9._()+\- ]", "_", folded).strip().lstrip(".")
    return folded or default


# ----------------------------------------------------------------------------------------------
# Binary layout
# ----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Header:
    version: int
    kem: str
    kdf: str
    aead: str
    salt: bytes
    nonce: bytes
    kem_ciphertext: bytes
    metadata: dict
    metadata_raw: bytes
    payload_size: int
    raw: bytes  # the full header: this exact byte string is the AEAD associated data

    @property
    def header_size(self) -> int:
        return len(self.raw)

    @property
    def total_size(self) -> int:
        return len(self.raw) + self.payload_size

    @property
    def plaintext_size(self) -> int:
        return self.payload_size - TAG_BYTES


@dataclass(frozen=True)
class Package:
    header: Header
    payload: bytes  # AES-256-GCM ciphertext || 16-byte tag

    @property
    def ciphertext(self) -> bytes:
        return self.payload[:-TAG_BYTES]

    @property
    def tag(self) -> bytes:
        return self.payload[-TAG_BYTES:]


def kdf_info(kem: str, aead: str = AEAD) -> bytes:
    """HKDF ``info``: binds format, version, KEM, AEAD and the key's purpose (payload encryption)."""
    return INFO_PREFIX + kem.encode() + b"/" + aead.encode() + b"/payload-key"


def build_header(kem: str, salt: bytes, nonce: bytes, kem_ciphertext: bytes, metadata_raw: bytes,
                 payload_size: int) -> bytes:
    if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
        raise ValueError("invalid salt or nonce length")
    fixed = _FIXED.pack(MAGIC, VERSION, KEM_IDS[kem], KDF_IDS[KDF], AEAD_IDS[AEAD],
                        len(kem_ciphertext), len(metadata_raw), payload_size)
    return fixed + salt + nonce + kem_ciphertext + metadata_raw


def max_package_bytes(max_plaintext: int) -> int:
    """Upper bound on the encoded size of any acceptable package with the given plaintext limit."""
    largest_ct = max(engine.SPECS[k].ciphertext or 0 for k in KEM_IDS)
    return PREFIX_BYTES + largest_ct + MAX_METADATA_BYTES + max_plaintext + TAG_BYTES


def parse(data: bytes, max_plaintext: int) -> Package:
    """Strictly parse a package without any key. Raises :class:`MalformedPackage` /
    :class:`PackageTooLarge`. Metadata returned here is *not yet authenticated*."""
    if len(data) < PREFIX_BYTES:
        raise MalformedPackage("Package is truncated")
    magic, version, kem_id, kdf_id, aead_id, ct_len, meta_len, payload_len = _FIXED.unpack_from(data)
    if magic != MAGIC:
        raise MalformedPackage("Not a LatticeZero package (bad magic bytes)")
    if version != VERSION:
        raise MalformedPackage(f"Unsupported package format version {version}")
    kem = _ID_TO_KEM.get(kem_id)
    if kem is None:
        raise MalformedPackage("Unknown KEM identifier")
    if _ID_TO_KDF.get(kdf_id) != KDF:
        raise MalformedPackage("Unknown KDF identifier")
    if _ID_TO_AEAD.get(aead_id) != AEAD:
        raise MalformedPackage("Unknown AEAD identifier")
    if ct_len != engine.SPECS[kem].ciphertext:
        raise MalformedPackage(f"KEM ciphertext length does not match {kem}")
    if not MIN_METADATA_BYTES <= meta_len <= MAX_METADATA_BYTES:
        raise MalformedPackage("Metadata length out of range")
    if payload_len < TAG_BYTES:
        raise MalformedPackage("Payload is shorter than the authentication tag")
    if payload_len - TAG_BYTES > max_plaintext:
        raise PackageTooLarge(f"Package payload exceeds the {max_plaintext}-byte limit")
    header_len = PREFIX_BYTES + ct_len + meta_len
    total = header_len + payload_len
    if len(data) < total:
        raise MalformedPackage("Package is truncated")
    if len(data) > total:
        raise MalformedPackage("Package has trailing data")
    salt = data[FIXED_BYTES:FIXED_BYTES + SALT_BYTES]
    nonce = data[FIXED_BYTES + SALT_BYTES:PREFIX_BYTES]
    kem_ct = data[PREFIX_BYTES:PREFIX_BYTES + ct_len]
    try:
        engine.check_kem_ciphertext(kem, kem_ct)
    except InvalidCiphertextError as exc:  # pragma: no cover - guarded by the length check above
        raise MalformedPackage(str(exc)) from None
    meta_raw = data[PREFIX_BYTES + ct_len:header_len]
    meta = decode_metadata(meta_raw)
    if meta["type"] == "file" and meta["original_size"] != payload_len - TAG_BYTES:
        raise MalformedPackage("File size in metadata does not match the payload length")
    header = Header(VERSION, kem, KDF, AEAD, salt, nonce, kem_ct, meta, meta_raw, payload_len,
                    data[:header_len])
    return Package(header, data[header_len:])


# ----------------------------------------------------------------------------------------------
# Seal / open
# ----------------------------------------------------------------------------------------------


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


@dataclass
class SealResult:
    data: bytes
    package: Package
    timing_ms: dict[str, float] = field(default_factory=dict)


@dataclass
class OpenResult:
    plaintext: bytes
    header: Header
    timing_ms: dict[str, float] = field(default_factory=dict)


def seal(public_key: engine.KemPublicKey, plaintext: bytes, metadata: dict) -> SealResult:
    """Encrypt ``plaintext`` to ``public_key``. Timings cover only the named operation."""
    t_total = time.perf_counter()
    kem = public_key.algorithm
    if kem not in KEM_IDS:
        raise InvalidKeyError("Packages require an ML-KEM public key")
    meta_raw = encode_metadata(metadata)
    if metadata["type"] == "file" and metadata["original_size"] != len(plaintext):
        raise ValueError("file metadata does not describe the plaintext")
    salt = engine.random_bytes(SALT_BYTES)
    nonce = engine.random_bytes(NONCE_BYTES)

    t0 = time.perf_counter()
    kem_ct, shared_secret = public_key.encapsulate()
    t_encap = _ms(t0)

    t0 = time.perf_counter()
    key = engine.hkdf_sha384(shared_secret, salt, kdf_info(kem), KEY_BYTES)
    t_kdf = _ms(t0)
    del shared_secret

    header = build_header(kem, salt, nonce, kem_ct, meta_raw, len(plaintext) + TAG_BYTES)
    t0 = time.perf_counter()
    payload = engine.aead_encrypt(AEAD, key, nonce, plaintext, header)
    t_enc = _ms(t0)
    del key

    data = header + payload
    pkg = Package(
        Header(VERSION, kem, KDF, AEAD, salt, nonce, kem_ct, metadata, meta_raw, len(payload), header),
        payload,
    )
    return SealResult(data, pkg, {"encapsulate": t_encap, "kdf": t_kdf, "encrypt": t_enc,
                                  "total": _ms(t_total)})


def open_package(private_key: engine.KemPrivateKey, data: bytes, max_plaintext: int,
                 expected_type: str | None = None) -> OpenResult:
    """Parse, decapsulate, derive and decrypt. Key-dependent failures raise one generic
    :class:`AuthenticationFailed`; a key for a different KEM raises :class:`InvalidKeyError`."""
    t_total = time.perf_counter()
    pkg = parse(data, max_plaintext)
    h = pkg.header
    if expected_type and h.metadata["type"] != expected_type:
        other = "file decryption" if h.metadata["type"] == "file" else "message decryption"
        raise MalformedPackage(f"This package contains a {h.metadata['type']}; use {other}")
    if private_key.algorithm != h.kem:
        raise InvalidKeyError(f"This package was encrypted for {h.kem}, but the private key is "
                              f"{private_key.algorithm}")

    t0 = time.perf_counter()
    try:
        shared_secret = private_key.decapsulate(h.kem_ciphertext)
    except (InvalidCiphertextError, OpenSSLError):
        raise AuthenticationFailed(GENERIC_AUTH_FAILURE) from None
    t_decap = _ms(t0)

    t0 = time.perf_counter()
    key = engine.hkdf_sha384(shared_secret, h.salt, kdf_info(h.kem, h.aead), KEY_BYTES)
    t_kdf = _ms(t0)
    del shared_secret

    t0 = time.perf_counter()
    try:
        plaintext = engine.aead_decrypt(h.aead, key, h.nonce, pkg.payload, h.raw)
    except AuthenticationFailed:
        raise AuthenticationFailed(GENERIC_AUTH_FAILURE) from None
    t_dec = _ms(t0)
    del key

    if h.metadata["type"] == "file" and (
        len(plaintext) != h.metadata["original_size"]
        or hashlib.sha256(plaintext).hexdigest() != h.metadata["sha256"]
    ):
        raise AuthenticationFailed(GENERIC_AUTH_FAILURE)
    return OpenResult(plaintext, h, {"decapsulate": t_decap, "kdf": t_kdf, "decrypt": t_dec,
                                     "total": _ms(t_total)})


# ----------------------------------------------------------------------------------------------
# ASCII armor (messages)
# ----------------------------------------------------------------------------------------------


def armor(data: bytes) -> str:
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i:i + ARMOR_LINE] for i in range(0, len(b64), ARMOR_LINE)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END])


def dearmor(text: str) -> bytes:
    """Accept an armored block or bare standard base64 (whitespace/line breaks ignored)."""
    text = text.strip()
    if text.startswith("-----"):
        lines = [ln.strip() for ln in text.splitlines()]
        lines = [ln for ln in lines if ln]
        if len(lines) < 2 or lines[0] != ARMOR_BEGIN or lines[-1] != ARMOR_END:
            raise MalformedPackage("Invalid armor: expected BEGIN/END LATTICEZERO MESSAGE lines")
        body = "".join(lines[1:-1])
    else:
        body = text
    body = re.sub(r"\s+", "", body)
    if not body:
        raise MalformedPackage("Package is empty")
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise MalformedPackage("Package is not valid base64") from None
