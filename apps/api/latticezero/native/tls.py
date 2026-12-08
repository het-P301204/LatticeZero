"""Native TLS 1.0–1.3 client probe: ctypes → libssl (OpenSSL >= 3.5) over memory BIOs.

Python owns the TCP socket (timeouts, byte counting, IP pinning); OpenSSL only sees two memory BIOs.
This lets the probe:

* connect **only** to an IP literal supplied by the caller (SSRF validation happens before this call),
* time the handshake exactly, from the first ClientHello flush to handshake completion,
* count handshake bytes on the wire, and detect a HelloRetryRequest from the first server record,
* offer an explicit group list (incl. hybrid ML-KEM groups) and read the negotiated group from
  ``SSL_get0_group_name`` — the group is never inferred from the cipher suite,
* verify the chain against a CA bundle (certifi for public targets, the lab CA for lab targets) and
  check the hostname separately, without ever aborting the handshake on verification failure
  (verification outcome is *reported*, never weakened),
* optionally send one bounded ``HEAD /`` over the established connection (64 KiB header cap,
  redirects are reported, never followed).

Every OpenSSL object is freed in ``finally`` blocks. No cryptographic primitive is implemented here.

``TLSObservation.error_code`` values: ``engine_unavailable``, ``client_unsupported_group``,
``client_config_error``, ``connect_timeout``, ``connection_refused``, ``network_unreachable``,
``connect_error``, ``handshake_timeout``, ``connection_closed``, ``tls_alert`` (peer sent a fatal
alert), ``tls_error`` (local protocol failure, e.g. no common version or cipher).
"""

from __future__ import annotations

import contextlib
import ctypes as C
import errno
import hashlib
import ipaddress
import math
import re
import socket
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from .openssl import NativeUnavailable, bind, native

# --- constants (OpenSSL public headers) ------------------------------------------------------------
VERSIONS = {"TLSv1.0": 0x0301, "TLSv1.1": 0x0302, "TLSv1.2": 0x0303, "TLSv1.3": 0x0304}
_SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
_SSL_CTRL_SET_GROUPS_LIST = 92
_SSL_CTRL_GET_PEER_SIGNATURE_NID = 108
_SSL_CTRL_SET_MIN_PROTO_VERSION = 123
_SSL_CTRL_SET_MAX_PROTO_VERSION = 124
_TLSEXT_NAMETYPE_HOST_NAME = 0
_SSL_VERIFY_NONE = 0
_SSL_ERROR_SSL = 1
_SSL_ERROR_WANT_READ = 2
_SSL_ERROR_WANT_WRITE = 3
_SSL_ERROR_ZERO_RETURN = 6
_SSL_OP_LEGACY_SERVER_CONNECT = 1 << 2
_X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS = 0x4
_ERR_REASON_MASK = 0x7FFFFF
_ERR_SYSTEM_FLAG = 0x80000000
_SSL_AD_REASON_OFFSET = 1000

# RFC 8446 §4.1.3: a HelloRetryRequest is a ServerHello with this fixed "random".
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

MAX_HTTP_HEADER_BYTES = 64 * 1024
USER_AGENT = "LatticeZero-Scanner/0.1 (TLS quantum-readiness assessment; HEAD only)"

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
PURE_PQC_GROUPS = ("MLKEM512", "MLKEM768", "MLKEM1024")
CLASSICAL_GROUPS = (
    "x25519",
    "x448",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "prime256v1",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
)

ALERTS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    22: "record_overflow",
    40: "handshake_failure",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
}

# OIDs for algorithms that older OID tables may not name (FIPS 204 / 205, NIST CSOR).
_PQC_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}
_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    **_PQC_SIG_OIDS,
}
_GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_CONNECT_ERRNOS_UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065}


def is_pqc_signature(name: str | None) -> bool:
    return bool(name) and (
        name.startswith("ML-DSA")
        or name.startswith("SLH-DSA")
        or name.startswith("mldsa")
        or name.startswith("slhdsa")
    )


def group_kind(name: str | None) -> str:
    """``hybrid_pqc`` | ``pqc`` | ``classical`` | ``unknown`` for an OpenSSL TLS group name."""
    if not name:
        return "unknown"
    up = name.upper()
    if up in PURE_PQC_GROUPS:
        return "pqc"
    if "MLKEM" in up:
        return "hybrid_pqc"
    if name.lower() in {g.lower() for g in CLASSICAL_GROUPS}:
        return "classical"
    return "unknown"


# --- ctypes bindings ---------------------------------------------------------------------------
class _Lib:
    def __init__(self) -> None:
        n = native().require()
        ls, lc, vp = n.ssl, n.crypto, C.c_void_p
        self.TLS_client_method = bind(ls, "TLS_client_method", vp, [])
        self.SSL_CTX_new_ex = bind(ls, "SSL_CTX_new_ex", vp, [vp, C.c_char_p, vp])
        self.SSL_CTX_free = bind(ls, "SSL_CTX_free", None, [vp])
        self.SSL_CTX_ctrl = bind(ls, "SSL_CTX_ctrl", C.c_long, [vp, C.c_int, C.c_long, vp])
        self.SSL_CTX_set_options = bind(ls, "SSL_CTX_set_options", C.c_uint64, [vp, C.c_uint64])
        self.SSL_CTX_set_cipher_list = bind(ls, "SSL_CTX_set_cipher_list", C.c_int, [vp, C.c_char_p])
        self.SSL_CTX_load_verify_locations = bind(
            ls, "SSL_CTX_load_verify_locations", C.c_int, [vp, C.c_char_p, C.c_char_p]
        )
        self.SSL_CTX_set_verify = bind(ls, "SSL_CTX_set_verify", None, [vp, C.c_int, vp])
        self.SSL_new = bind(ls, "SSL_new", vp, [vp])
        self.SSL_free = bind(ls, "SSL_free", None, [vp])
        self.SSL_ctrl = bind(ls, "SSL_ctrl", C.c_long, [vp, C.c_int, C.c_long, vp])
        self.SSL_set_bio = bind(ls, "SSL_set_bio", None, [vp, vp, vp])
        self.SSL_set_connect_state = bind(ls, "SSL_set_connect_state", None, [vp])
        self.SSL_do_handshake = bind(ls, "SSL_do_handshake", C.c_int, [vp])
        self.SSL_get_error = bind(ls, "SSL_get_error", C.c_int, [vp, C.c_int])
        self.SSL_write = bind(ls, "SSL_write", C.c_int, [vp, C.c_char_p, C.c_int])
        self.SSL_read = bind(ls, "SSL_read", C.c_int, [vp, C.c_char_p, C.c_int])
        self.SSL_get_version = bind(ls, "SSL_get_version", C.c_char_p, [vp])
        self.SSL_get0_group_name = bind(ls, "SSL_get0_group_name", C.c_char_p, [vp])
        self.SSL_get_current_cipher = bind(ls, "SSL_get_current_cipher", vp, [vp])
        self.SSL_CIPHER_get_name = bind(ls, "SSL_CIPHER_get_name", C.c_char_p, [vp])
        self.SSL_CIPHER_standard_name = bind(ls, "SSL_CIPHER_standard_name", C.c_char_p, [vp])
        self.SSL_get_verify_result = bind(ls, "SSL_get_verify_result", C.c_long, [vp])
        self.SSL_get0_peer_certificate = bind(ls, "SSL_get0_peer_certificate", vp, [vp])
        self.SSL_get_peer_cert_chain = bind(ls, "SSL_get_peer_cert_chain", vp, [vp])
        self.SSL_get_peer_signature_type_nid = bind(
            ls, "SSL_get_peer_signature_type_nid", C.c_int, [vp, C.POINTER(C.c_int)]
        )
        self.BIO_new = bind(lc, "BIO_new", vp, [vp])
        self.BIO_free = bind(lc, "BIO_free", C.c_int, [vp])
        self.BIO_s_mem = bind(lc, "BIO_s_mem", vp, [])
        self.BIO_read = bind(lc, "BIO_read", C.c_int, [vp, C.c_char_p, C.c_int])
        self.BIO_write = bind(lc, "BIO_write", C.c_int, [vp, C.c_char_p, C.c_int])
        self.BIO_ctrl_pending = bind(lc, "BIO_ctrl_pending", C.c_size_t, [vp])
        self.i2d_X509 = bind(lc, "i2d_X509", C.c_int, [vp, C.POINTER(C.c_void_p)])
        self.X509_check_host = bind(
            lc, "X509_check_host", C.c_int, [vp, C.c_char_p, C.c_size_t, C.c_uint, vp]
        )
        self.X509_check_ip_asc = bind(lc, "X509_check_ip_asc", C.c_int, [vp, C.c_char_p, C.c_uint])
        self.X509_verify_cert_error_string = bind(lc, "X509_verify_cert_error_string", C.c_char_p, [C.c_long])
        self.OPENSSL_sk_num = bind(lc, "OPENSSL_sk_num", C.c_int, [vp])
        self.OPENSSL_sk_value = bind(lc, "OPENSSL_sk_value", vp, [vp, C.c_int])
        self.OBJ_nid2sn = bind(lc, "OBJ_nid2sn", C.c_char_p, [C.c_int])
        self.ERR_get_error = bind(lc, "ERR_get_error", C.c_ulong, [])
        self.ERR_clear_error = bind(lc, "ERR_clear_error", None, [])
        self.ERR_error_string_n = bind(lc, "ERR_error_string_n", None, [C.c_ulong, C.c_char_p, C.c_size_t])


_lib: _Lib | None = None
_lib_lock = threading.Lock()


def _L() -> _Lib:
    global _lib
    if _lib is None:
        with _lib_lock:
            if _lib is None:
                _lib = _Lib()
    return _lib


def available() -> bool:
    try:
        _L()
        return True
    except (NativeUnavailable, AttributeError, OSError):
        return False


def supported_groups(candidates: Sequence[str]) -> list[str]:
    """Return the subset of ``candidates`` the local libssl accepts in a client group list."""
    lib = _L()
    out: list[str] = []
    ctx = lib.SSL_CTX_new_ex(None, None, lib.TLS_client_method())
    if not ctx:
        return out
    try:
        for g in candidates:
            if (
                _GROUP_RE.match(g)
                and lib.SSL_CTX_ctrl(ctx, _SSL_CTRL_SET_GROUPS_LIST, 0, C.c_char_p(g.encode())) == 1
            ):
                out.append(g)
        lib.ERR_clear_error()
    finally:
        lib.SSL_CTX_free(ctx)
    return out


# --- results -----------------------------------------------------------------------------------
@dataclass
class ProbeResult:
    """``observation`` is a TLSObservation (docs/API.md). ``http`` is set when ``http_head`` was requested
    and the handshake succeeded: ``{"status", "headers", "error", "bytes_read"}``."""

    observation: dict[str, Any]
    http: dict[str, Any] | None = None
    alert: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class _Fail(Exception):
    def __init__(self, code: str, message: str, alert: int | None = None) -> None:
        super().__init__(message)
        self.code, self.message, self.alert = code, message, alert


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _empty_observation(
    ip: str, port: int, host: str, sni: str | None, groups: Sequence[str]
) -> dict[str, Any]:
    return {
        "ok": False,
        "error": None,
        "error_code": None,
        "target": {"host": host, "ip": ip, "port": port, "sni": sni or ""},
        "offered_groups": list(groups),
        "tls_version": None,
        "group": None,
        "group_kind": "unknown",
        "cipher_suite": None,
        "peer_signature_algorithm": None,
        "handshake_ms": None,
        "bytes_sent": None,
        "bytes_received": None,
        "hello_retry": False,
        "certificate": None,
        "chain": [],
        "verification": None,
        "measured_at": _now_iso(),
    }


def _drain_errors(lib: _Lib) -> tuple[str, int | None, int | None]:
    """Return (message, alert_number_or_None, reason) from the thread-local OpenSSL error queue."""
    msgs: list[str] = []
    alert = reason = None
    while True:
        code = lib.ERR_get_error()
        if not code:
            break
        buf = C.create_string_buffer(256)
        lib.ERR_error_string_n(code, buf, 256)
        msgs.append(buf.value.decode(errors="replace"))
        if not code & _ERR_SYSTEM_FLAG:
            r = code & _ERR_REASON_MASK
            reason = r
            if _SSL_AD_REASON_OFFSET <= r < _SSL_AD_REASON_OFFSET + 256:
                alert = r - _SSL_AD_REASON_OFFSET
    short = [m.split(":")[-1] if m.count(":") >= 4 else m for m in msgs[-2:]]
    return "; ".join(short) or "TLS handshake failed", alert, reason


# --- certificate parsing -----------------------------------------------------------------------
def _oid_name(oid: x509.ObjectIdentifier) -> str:
    dotted = oid.dotted_string
    if dotted in _PQC_SIG_OIDS:
        return _PQC_SIG_OIDS[dotted]
    name = getattr(oid, "_name", None)
    return name if name and name != "Unknown OID" else dotted


def _key_info(cert: x509.Certificate) -> tuple[str, int | None, str | None]:
    try:
        alg = _KEY_OIDS.get(
            cert.public_key_algorithm_oid.dotted_string, _oid_name(cert.public_key_algorithm_oid)
        )
    except Exception:  # noqa: BLE001 — unusual SPKI; report what we can
        alg = "unknown"
    bits: int | None = None
    curve: str | None = None
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            bits = pk.key_size
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            bits, curve = pk.curve.key_size, pk.curve.name
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            bits = 256
        elif isinstance(pk, ed448.Ed448PublicKey):
            bits = 456
    except Exception:  # noqa: BLE001, S110 — key types the bindings cannot load; algorithm still reported
        pass
    return alg, bits, curve


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def describe_certificate(der: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    alg, bits, curve = _key_info(cert)
    not_before, not_after = _utc(cert.not_valid_before_utc), _utc(cert.not_valid_after_utc)
    san: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        san = [str(v) for v in ext.get_values_for_type(x509.DNSName)]
        san += [str(v) for v in ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    except Exception:  # noqa: BLE001 — malformed SAN; leave empty
        san = []
    sig = _oid_name(cert.signature_algorithm_oid)
    remaining = (not_after - datetime.now(UTC)).total_seconds() / 86400
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": math.floor(remaining),
        "public_key_algorithm": alg,
        "public_key_bits": bits,
        "curve": curve,
        "signature_algorithm": sig,
        "san": san[:100],
        "sha256": hashlib.sha256(der).hexdigest(),
        "is_pqc": is_pqc_signature(alg),
    }


def _chain_entry(desc: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "subject",
        "issuer",
        "public_key_algorithm",
        "public_key_bits",
        "signature_algorithm",
        "not_after",
    )
    return {k: desc[k] for k in keys}


def _x509_der(lib: _Lib, x: int) -> bytes:
    n = lib.i2d_X509(x, None)
    if n <= 0 or n > 1 << 20:
        raise ValueError("certificate encoding failed")
    buf = C.create_string_buffer(n)
    p = C.c_void_p(C.addressof(buf))
    if lib.i2d_X509(x, C.byref(p)) != n:
        raise ValueError("certificate encoding failed")
    return buf.raw[:n]


_HASH_SUFFIX = {"SHA256": "sha256", "SHA384": "sha384", "SHA512": "sha512", "SHA1": "sha1"}
_ECDSA_SCHEME = {
    "sha256": "ecdsa_secp256r1_sha256",
    "sha384": "ecdsa_secp384r1_sha384",
    "sha512": "ecdsa_secp521r1_sha512",
    "sha1": "ecdsa_sha1",
}


def _peer_signature_name(lib: _Lib, ssl: int, cert_key_alg: str | None) -> str | None:
    """IANA SignatureScheme name of the peer's handshake signature (CertificateVerify/ServerKeyExchange)."""
    tnid = C.c_int(0)
    if lib.SSL_get_peer_signature_type_nid(ssl, C.byref(tnid)) != 1 or tnid.value == 0:
        return None
    hnid = C.c_int(0)
    lib.SSL_ctrl(ssl, _SSL_CTRL_GET_PEER_SIGNATURE_NID, 0, C.c_void_p(C.addressof(hnid)))
    tname = (lib.OBJ_nid2sn(tnid.value) or b"").decode()
    hname = (
        _HASH_SUFFIX.get((lib.OBJ_nid2sn(hnid.value) or b"").decode().upper().replace("-", ""))
        if hnid.value
        else None
    )
    if tname in ("id-ecPublicKey", "EC"):
        return _ECDSA_SCHEME.get(hname or "", f"ecdsa_{hname}" if hname else "ecdsa")
    if tname in ("RSASSA-PSS", "rsassaPss"):
        kind = "pss" if cert_key_alg == "RSA-PSS" else "rsae"
        return f"rsa_pss_{kind}_{hname}" if hname else f"rsa_pss_{kind}"
    if tname in ("rsaEncryption", "RSA"):
        return f"rsa_pkcs1_{hname}" if hname else "rsa_pkcs1"
    if tname in ("ED25519", "Ed25519"):
        return "ed25519"
    if tname in ("ED448", "Ed448"):
        return "ed448"
    low = tname.lower().removeprefix("id-")
    if low.startswith("ml-dsa-"):
        return "mldsa" + low.split("-")[-1]  # IANA: mldsa44 / mldsa65 / mldsa87
    if low.startswith("slh-dsa-"):
        return low.replace("-", "_").replace("slh_dsa", "slhdsa", 1)
    return tname or None


# --- the probe ---------------------------------------------------------------------------------
def probe(
    ip: str,
    port: int,
    *,
    host: str | None = None,
    sni: str | None = None,
    groups: Sequence[str],
    key_shares: Sequence[str] | None = None,
    min_version: str = "TLSv1.2",
    max_version: str = "TLSv1.3",
    ca_file: str | None = None,
    verify_name: str | None = None,
    legacy: bool = False,
    connect_timeout: float = 6.0,
    io_timeout: float = 8.0,
    deadline: float | None = None,
    http_head: bool = False,
    http_host: str | None = None,
    max_header_bytes: int = MAX_HTTP_HEADER_BYTES,
) -> ProbeResult:
    """One TLS handshake to an already-validated IP literal.

    ``groups`` are OpenSSL group names in preference order; ``key_shares`` (subset of ``groups``) get
    a key share in the first ClientHello (default: OpenSSL's default, i.e. the first group only).
    ``legacy=True`` lowers the client security level to 0 and allows legacy renegotiation for that
    probe only — used solely to *detect* TLS 1.0/1.1 support. ``deadline`` is a ``time.monotonic()``
    bound across connect + handshake + HTTP.
    """
    addr = ipaddress.ip_address(ip)  # raises ValueError for anything that is not an IP literal
    if not 0 < int(port) < 65536:
        raise ValueError("invalid port")
    for g in groups:
        if not _GROUP_RE.match(g):
            raise ValueError(f"invalid group name: {g!r}")
    if min_version not in VERSIONS or max_version not in VERSIONS:
        raise ValueError("invalid TLS version")
    if sni is not None:
        sni = sni.rstrip(".")
        try:
            ipaddress.ip_address(sni)
            sni = None  # RFC 6066: literal IP addresses are not permitted in SNI
        except ValueError:
            pass
    shares = set(key_shares or ())
    group_list = ":".join(("*" if (g in shares) else "") + g for g in groups)
    host = host or sni or str(addr)
    verify_name = verify_name or sni or str(addr)
    obs = _empty_observation(str(addr), int(port), host, sni, groups)
    deadline = deadline if deadline is not None else time.monotonic() + connect_timeout + io_timeout + 10
    try:
        lib = _L()
    except NativeUnavailable as exc:
        obs.update(error=str(exc), error_code="engine_unavailable")
        return ProbeResult(obs)

    ctx = ssl = sock = None
    io: _SocketIO | None = None
    result = ProbeResult(obs)
    try:
        lib.ERR_clear_error()
        ctx = lib.SSL_CTX_new_ex(None, None, lib.TLS_client_method())
        if not ctx:
            raise _Fail("client_config_error", "SSL_CTX_new_ex failed")
        if (
            lib.SSL_CTX_ctrl(ctx, _SSL_CTRL_SET_MIN_PROTO_VERSION, VERSIONS[min_version], None) != 1
            or lib.SSL_CTX_ctrl(ctx, _SSL_CTRL_SET_MAX_PROTO_VERSION, VERSIONS[max_version], None) != 1
        ):
            raise _Fail("client_config_error", "Could not set protocol version range")
        if lib.SSL_CTX_ctrl(ctx, _SSL_CTRL_SET_GROUPS_LIST, 0, C.c_char_p(group_list.encode())) != 1:
            lib.ERR_clear_error()
            raise _Fail(
                "client_unsupported_group",
                f"The local TLS engine does not support the group list {':'.join(groups)}",
            )
        if legacy:
            lib.SSL_CTX_set_options(ctx, _SSL_OP_LEGACY_SERVER_CONNECT)
            if lib.SSL_CTX_set_cipher_list(ctx, b"DEFAULT:@SECLEVEL=0") != 1:
                raise _Fail("client_config_error", "Could not configure legacy cipher list")
        ca_file = ca_file or certifi.where()
        ca_loaded = lib.SSL_CTX_load_verify_locations(ctx, ca_file.encode(), None) == 1
        lib.ERR_clear_error()
        # Verification is evaluated and *reported*; the handshake is not aborted so the configuration
        # of untrusted endpoints can still be observed. Trust is never asserted unless the result is 0.
        lib.SSL_CTX_set_verify(ctx, _SSL_VERIFY_NONE, None)

        ssl = lib.SSL_new(ctx)
        if not ssl:
            raise _Fail("client_config_error", "SSL_new failed")
        rbio, wbio = lib.BIO_new(lib.BIO_s_mem()), lib.BIO_new(lib.BIO_s_mem())
        if not rbio or not wbio:
            for b in (rbio, wbio):
                if b:
                    lib.BIO_free(b)
            raise _Fail("client_config_error", "BIO_new failed")
        lib.SSL_set_bio(ssl, rbio, wbio)  # ssl now owns both BIOs (freed by SSL_free)
        lib.SSL_set_connect_state(ssl)
        if sni:
            lib.SSL_ctrl(
                ssl,
                _SSL_CTRL_SET_TLSEXT_HOSTNAME,
                _TLSEXT_NAMETYPE_HOST_NAME,
                C.cast(C.c_char_p(sni.encode("ascii")), C.c_void_p),
            )

        # --- TCP connect to the pinned IP (no name resolution happens here) ---
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        ct = min(connect_timeout, deadline - time.monotonic())
        if ct <= 0:
            raise _Fail("connect_timeout", "No time left to connect")
        sock.settimeout(ct)
        try:
            sock.connect((str(addr), int(port)))
        except TimeoutError as exc:
            raise _Fail(
                "connect_timeout", f"TCP connect to {addr}:{port} timed out after {ct:.1f} s"
            ) from exc
        except ConnectionRefusedError as exc:
            raise _Fail("connection_refused", f"TCP connection to {addr}:{port} was refused") from exc
        except OSError as exc:
            code = "network_unreachable" if exc.errno in _CONNECT_ERRNOS_UNREACHABLE else "connect_error"
            raise _Fail(
                code, f"TCP connect to {addr}:{port} failed ({exc.strerror or type(exc).__name__})"
            ) from exc
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        hs_deadline = min(deadline, time.monotonic() + io_timeout)
        io = _SocketIO(lib, ssl, wbio, rbio, sock)
        io.handshake(hs_deadline)
        obs["handshake_ms"] = round(io.handshake_s * 1000, 3)
        obs["bytes_sent"], obs["bytes_received"] = io.sent, io.received
        obs["hello_retry"] = io.hello_retry
        obs["ok"] = True
        obs["tls_version"] = (lib.SSL_get_version(ssl) or b"").decode() or None
        gname = lib.SSL_get0_group_name(ssl)
        obs["group"] = gname.decode() if gname else None
        obs["group_kind"] = group_kind(obs["group"])
        cipher = lib.SSL_get_current_cipher(ssl)
        if cipher:
            std = lib.SSL_CIPHER_standard_name(cipher)
            obs["cipher_suite"] = (std or lib.SSL_CIPHER_get_name(cipher) or b"").decode() or None
            result.extra["openssl_cipher"] = (lib.SSL_CIPHER_get_name(cipher) or b"").decode()
        _collect_certificates(lib, ssl, obs, ca_file if ca_loaded else None, verify_name)

        if http_head:
            http_deadline = min(deadline, time.monotonic() + io_timeout)
            hh = http_host or host
            if addr.version == 6 and hh == str(addr):
                hh = f"[{hh}]"
            if int(port) != 443:
                hh = f"{hh}:{port}"
            result.http = io.head(hh, http_deadline, max_header_bytes)
    except _Fail as f:
        obs["error"], obs["error_code"] = f.message, f.code
        result.alert = f.alert
        if io is not None:  # partial handshake: keep the wire counts for diagnosis
            obs["bytes_sent"], obs["bytes_received"] = io.sent, io.received
            obs["hello_retry"] = io.hello_retry
    finally:
        if ssl:
            lib.SSL_free(ssl)
        if ctx:
            lib.SSL_CTX_free(ctx)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()
        lib.ERR_clear_error()
    return result


def _collect_certificates(lib: _Lib, ssl: int, obs: dict, ca_file: str | None, verify_name: str) -> None:
    leaf = lib.SSL_get0_peer_certificate(ssl)  # borrowed reference
    if not leaf:
        return
    try:
        cert = describe_certificate(_x509_der(lib, leaf))
    except Exception:  # noqa: BLE001 — unparseable certificate is reported, not fatal
        cert = None
    obs["certificate"] = cert
    chain: list[dict] = []
    stack = lib.SSL_get_peer_cert_chain(ssl)  # borrowed; on the client it includes the leaf
    if stack:
        for i in range(min(lib.OPENSSL_sk_num(stack), 10)):
            x = lib.OPENSSL_sk_value(stack, i)
            if not x:
                continue
            try:
                chain.append(_chain_entry(describe_certificate(_x509_der(lib, x))))
            except Exception:  # noqa: BLE001, S112 — skip an unparseable chain element, keep the rest
                continue
    obs["chain"] = chain
    code = int(lib.SSL_get_verify_result(ssl))
    msg = (lib.X509_verify_cert_error_string(code) or b"").decode() or "unknown"
    trusted: bool | None = code == 0
    if ca_file is None:  # a problem on this host, not the server's: report it as unknown
        trusted, msg = None, "CA bundle could not be loaded; chain not verified"
    try:
        ipaddress.ip_address(verify_name)
        match = lib.X509_check_ip_asc(leaf, verify_name.encode(), 0) == 1
    except ValueError:
        name = verify_name.encode("ascii")
        match = lib.X509_check_host(leaf, name, len(name), _X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, None) == 1
    obs["verification"] = {"trusted": trusted, "code": code, "message": msg, "hostname_match": match}
    obs["peer_signature_algorithm"] = _peer_signature_name(
        lib, ssl, cert["public_key_algorithm"] if cert else None
    )


class _SocketIO:
    """Shuttles bytes between the socket and the memory BIOs, counting and timing them."""

    def __init__(self, lib: _Lib, ssl: int, wbio: int, rbio: int, sock: socket.socket) -> None:
        self.lib, self.ssl, self.wbio, self.rbio, self.sock = lib, ssl, wbio, rbio, sock
        self.sent = self.received = 0
        self.t0: float | None = None
        self.handshake_s = 0.0
        self.first_server_bytes = b""
        self.hello_retry = False
        self._buf = C.create_string_buffer(16384)

    def flush(self) -> int:
        n_total = 0
        while self.lib.BIO_ctrl_pending(self.wbio):
            n = self.lib.BIO_read(self.wbio, self._buf, len(self._buf))
            if n <= 0:
                break
            if self.t0 is None:
                self.t0 = time.perf_counter()  # first ClientHello flush
            try:
                self.sock.sendall(self._buf.raw[:n])
            except OSError as exc:
                raise _Fail(
                    "connection_closed", f"Connection lost while sending ({type(exc).__name__})"
                ) from exc
            n_total += n
        return n_total

    def recv(self, deadline: float, phase: str) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _Fail("handshake_timeout", f"Timed out waiting for the server during {phase}")
        self.sock.settimeout(remaining)
        try:
            data = self.sock.recv(16384)
        except TimeoutError as exc:
            raise _Fail("handshake_timeout", f"Timed out waiting for the server during {phase}") from exc
        except OSError as exc:
            raise _Fail("connection_closed", f"Connection reset by peer during {phase}") from exc
        if data:
            self.lib.BIO_write(self.rbio, data, len(data))
        return data

    def handshake(self, deadline: float) -> None:
        lib = self.lib
        while True:
            lib.ERR_clear_error()
            r = lib.SSL_do_handshake(self.ssl)
            self.sent += self.flush()
            if r == 1:
                self.handshake_s = time.perf_counter() - (self.t0 or time.perf_counter())
                return
            err = lib.SSL_get_error(self.ssl, r)
            if err == _SSL_ERROR_WANT_READ:
                data = self.recv(deadline, "the handshake")
                if not data:
                    raise _Fail("connection_closed", "Server closed the connection during the handshake")
                self.received += len(data)
                if len(self.first_server_bytes) < 64:
                    self.first_server_bytes += data[: 64 - len(self.first_server_bytes)]
                    self.hello_retry = self.hello_retry or _is_hrr(self.first_server_bytes)
                continue
            if err == _SSL_ERROR_WANT_WRITE:
                continue
            message, alert, _reason = _drain_errors(lib)
            if alert is not None:
                name = ALERTS.get(alert, "alert")
                raise _Fail("tls_alert", f"Server sent TLS alert {name} ({alert})", alert)
            raise _Fail("tls_error", f"TLS handshake failed: {message}")

    def head(self, host_header: str, deadline: float, cap: int) -> dict[str, Any]:
        lib = self.lib
        req = (
            f"HEAD / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        out: dict[str, Any] = {"status": None, "headers": {}, "error": None, "bytes_read": 0}
        try:
            if lib.SSL_write(self.ssl, req, len(req)) != len(req):
                raise _Fail("http_error", "Could not write HTTP request")
            self.flush()
            data = b""
            rbuf = C.create_string_buffer(16384)
            while b"\r\n\r\n" not in data:
                if len(data) > cap:
                    out["error"] = f"Response headers exceed the {cap // 1024} KiB limit; not parsed"
                    out["bytes_read"] = len(data)
                    out["status"] = _status_code(data)
                    return out
                lib.ERR_clear_error()
                n = lib.SSL_read(self.ssl, rbuf, len(rbuf))
                if n > 0:
                    data += rbuf.raw[:n]
                    continue
                err = lib.SSL_get_error(self.ssl, n)
                self.flush()
                if err == _SSL_ERROR_WANT_READ:
                    if not self.recv(deadline, "the HTTP response"):
                        break
                    continue
                if err == _SSL_ERROR_ZERO_RETURN:
                    break
                message, _a, _r = _drain_errors(lib)
                raise _Fail("http_error", f"TLS error while reading the HTTP response: {message}")
            out["bytes_read"] = len(data)
            head = data.split(b"\r\n\r\n", 1)[0]
            if len(head) > cap:
                out["error"] = f"Response headers exceed the {cap // 1024} KiB limit; not parsed"
                out["status"] = _status_code(head)
                return out
            out["status"], out["headers"] = _parse_head(head)
            if out["status"] is None:
                out["error"] = "No valid HTTP response received"
        except _Fail as f:
            out["error"] = f.message
        return out


def _is_hrr(b: bytes) -> bool:
    # record: type(1)=0x16 version(2) length(2) | handshake: type(1)=0x02 length(3) version(2) random(32)
    return len(b) >= 43 and b[0] == 0x16 and b[5] == 0x02 and b[11:43] == HRR_RANDOM


def _status_code(data: bytes) -> int | None:
    m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", data)
    return int(m.group(1)) if m else None


_KEEP_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "location",
    "server",
    "alt-svc",
    "content-type",
    "via",
    "x-cache",
    "cf-ray",
}


def _parse_head(head: bytes) -> tuple[int | None, dict[str, str]]:
    """Parse status + an allow-list of security-relevant headers (no cookies are kept)."""
    lines = head.decode("latin-1").split("\r\n")
    status = _status_code(lines[0].encode("latin-1")) if lines else None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if name in _KEEP_HEADERS:
            value = value.strip()[:2048]
            headers[name] = f"{headers[name]}, {value}" if name in headers else value
    return status, headers
