"""ctypes bindings to OpenSSL >= 3.5 EVP for KEM and signature algorithms.

Used for algorithms the pyca/cryptography bindings don't expose (ML-KEM-512, SLH-DSA) and
for cross-provider interoperability tests. All primitives are OpenSSL's; this module only manages
EVP objects, OSSL_PARAM arrays and PEM (SPKI / PKCS#8) encoding through public OpenSSL APIs.
"""

from __future__ import annotations

import ctypes as C
import threading
import weakref
from functools import cache

from .openssl import OpenSSLError, bind, last_error, native

vp = C.c_void_p
size_t_p = C.POINTER(C.c_size_t)

OSSL_PARAM_INTEGER = 1
OSSL_PARAM_UNSIGNED_INTEGER = 2
OSSL_PARAM_UTF8_STRING = 4
OSSL_PARAM_OCTET_STRING = 5
OSSL_PARAM_UNMODIFIED = C.c_size_t(-1).value
BIO_CTRL_INFO = 3


class OSSL_PARAM(C.Structure):  # mirrors the C struct name
    _fields_ = [
        ("key", C.c_char_p),
        ("data_type", C.c_uint),
        ("data", vp),
        ("data_size", C.c_size_t),
        ("return_size", C.c_size_t),
    ]


class _Params:
    """Builds a NULL-terminated OSSL_PARAM array and keeps the backing buffers alive."""

    def __init__(self) -> None:
        self._items: list[tuple[bytes, int, object, int]] = []
        self._keep: list[object] = []

    def octets(self, key: str, value: bytes) -> _Params:
        buf = C.create_string_buffer(value, len(value))
        self._keep.append(buf)
        self._items.append((key.encode(), OSSL_PARAM_OCTET_STRING, C.cast(buf, vp), len(value)))
        return self

    def integer(self, key: str, value: int) -> _Params:
        v = C.c_int(value)
        self._keep.append(v)
        self._items.append((key.encode(), OSSL_PARAM_INTEGER, C.cast(C.pointer(v), vp), C.sizeof(v)))
        return self

    def array(self):
        arr = (OSSL_PARAM * (len(self._items) + 1))()
        for i, (k, t, d, n) in enumerate(self._items):
            arr[i].key, arr[i].data_type, arr[i].data, arr[i].data_size = k, t, d, n
            arr[i].return_size = OSSL_PARAM_UNMODIFIED
        self._keep.append(arr)
        return arr


# Password callback that always refuses: prevents OpenSSL from prompting on a terminal
# when given an encrypted PEM, which would block a server thread.
_PEM_CB = C.CFUNCTYPE(C.c_int, C.c_char_p, C.c_int, C.c_int, vp)
_no_password = _PEM_CB(lambda buf, size, rwflag, u: 0)


class _Lib:
    """Lazily bound EVP function table."""

    def __init__(self) -> None:
        n = native().require()
        lc = n.crypto
        self.lc = lc
        b = lambda name, res, args: bind(lc, name, res, args)  # noqa: E731
        self.CTX_new_from_name = b("EVP_PKEY_CTX_new_from_name", vp, [vp, C.c_char_p, C.c_char_p])
        self.CTX_new_from_pkey = b("EVP_PKEY_CTX_new_from_pkey", vp, [vp, vp, C.c_char_p])
        self.CTX_free = b("EVP_PKEY_CTX_free", None, [vp])
        self.CTX_set_params = b("EVP_PKEY_CTX_set_params", C.c_int, [vp, vp])
        self.keygen_init = b("EVP_PKEY_keygen_init", C.c_int, [vp])
        self.generate = b("EVP_PKEY_generate", C.c_int, [vp, C.POINTER(vp)])
        self.pkey_free = b("EVP_PKEY_free", None, [vp])
        self.get0_type_name = b("EVP_PKEY_get0_type_name", C.c_char_p, [vp])
        self.is_a = b("EVP_PKEY_is_a", C.c_int, [vp, C.c_char_p])
        self.get_raw_public = b("EVP_PKEY_get_raw_public_key", C.c_int, [vp, C.c_char_p, size_t_p])
        self.get_raw_private = b("EVP_PKEY_get_raw_private_key", C.c_int, [vp, C.c_char_p, size_t_p])
        self.get_octet_param = b(
            "EVP_PKEY_get_octet_string_param", C.c_int, [vp, C.c_char_p, C.c_char_p, C.c_size_t, size_t_p]
        )
        self.new_raw_public = b(
            "EVP_PKEY_new_raw_public_key_ex", vp, [vp, C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t]
        )
        self.new_raw_private = b(
            "EVP_PKEY_new_raw_private_key_ex", vp, [vp, C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t]
        )
        self.encap_init = b("EVP_PKEY_encapsulate_init", C.c_int, [vp, vp])
        self.encap = b("EVP_PKEY_encapsulate", C.c_int, [vp, C.c_char_p, size_t_p, C.c_char_p, size_t_p])
        self.decap_init = b("EVP_PKEY_decapsulate_init", C.c_int, [vp, vp])
        self.decap = b("EVP_PKEY_decapsulate", C.c_int, [vp, C.c_char_p, size_t_p, C.c_char_p, C.c_size_t])
        self.sig_fetch = b("EVP_SIGNATURE_fetch", vp, [vp, C.c_char_p, C.c_char_p])
        self.sig_free = b("EVP_SIGNATURE_free", None, [vp])
        self.sign_msg_init = b("EVP_PKEY_sign_message_init", C.c_int, [vp, vp, vp])
        self.sign = b("EVP_PKEY_sign", C.c_int, [vp, C.c_char_p, size_t_p, C.c_char_p, C.c_size_t])
        self.verify_msg_init = b("EVP_PKEY_verify_message_init", C.c_int, [vp, vp, vp])
        self.verify = b("EVP_PKEY_verify", C.c_int, [vp, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t])
        self.BIO_new = b("BIO_new", vp, [vp])
        self.BIO_s_mem = b("BIO_s_mem", vp, [])
        self.BIO_new_mem_buf = b("BIO_new_mem_buf", vp, [C.c_char_p, C.c_int])
        self.BIO_free = b("BIO_free", C.c_int, [vp])
        self.BIO_ctrl = b("BIO_ctrl", C.c_long, [vp, C.c_int, C.c_long, vp])
        self.PEM_write_PUBKEY = b("PEM_write_bio_PUBKEY", C.c_int, [vp, vp])
        self.PEM_write_PrivateKey = b(
            "PEM_write_bio_PrivateKey", C.c_int, [vp, vp, vp, C.c_char_p, C.c_int, vp, vp]
        )
        self.PEM_read_PUBKEY = b("PEM_read_bio_PUBKEY", vp, [vp, vp, _PEM_CB, vp])
        self.PEM_read_PrivateKey = b("PEM_read_bio_PrivateKey", vp, [vp, vp, _PEM_CB, vp])
        self.ERR_clear = b("ERR_clear_error", None, [])
        self.cleanse = b("OPENSSL_cleanse", None, [vp, C.c_size_t])

    def fail(self, what: str) -> OpenSSLError:
        return OpenSSLError(f"{what}: {last_error(self.lc)}")


_lib_lock = threading.Lock()


@cache
def lib() -> _Lib:
    with _lib_lock:
        return _Lib()


def _wipe(buf: C.Array) -> None:
    """Best-effort zeroisation of a ctypes buffer that held secret material."""
    lib().cleanse(C.cast(buf, vp), C.sizeof(buf))


class EvpKey:
    """Owning wrapper around an ``EVP_PKEY*`` (freed automatically)."""

    def __init__(self, ptr: int, has_private: bool) -> None:
        if not ptr:
            raise OpenSSLError("null EVP_PKEY")
        self.ptr = vp(ptr)
        self.has_private = has_private
        self._finalizer = weakref.finalize(self, lib().pkey_free, self.ptr)

    # ---- construction ---------------------------------------------------------------------
    @classmethod
    def generate(cls, algorithm: str, params: _Params | None = None) -> EvpKey:
        L = lib()
        L.ERR_clear()
        ctx = L.CTX_new_from_name(None, algorithm.encode(), None)
        if not ctx:
            raise L.fail(f"unsupported algorithm {algorithm}")
        try:
            if L.keygen_init(ctx) != 1:
                raise L.fail("keygen init")
            if params is not None and L.CTX_set_params(ctx, params.array()) != 1:
                raise L.fail("keygen params")
            out = vp()
            if L.generate(ctx, C.byref(out)) != 1:
                raise L.fail("keygen")
            return cls(out.value, True)
        finally:
            L.CTX_free(ctx)

    @classmethod
    def from_raw_public(cls, algorithm: str, raw: bytes) -> EvpKey:
        L = lib()
        L.ERR_clear()
        p = L.new_raw_public(None, algorithm.encode(), None, raw, len(raw))
        if not p:
            raise L.fail("invalid public key")
        return cls(p, False)

    @classmethod
    def from_raw_private(cls, algorithm: str, raw: bytes) -> EvpKey:
        L = lib()
        L.ERR_clear()
        p = L.new_raw_private(None, algorithm.encode(), None, raw, len(raw))
        if not p:
            raise L.fail("invalid private key")
        return cls(p, True)

    @classmethod
    def from_pem(cls, pem: bytes, private: bool) -> EvpKey:
        L = lib()
        L.ERR_clear()
        bio = L.BIO_new_mem_buf(pem, len(pem))
        if not bio:
            raise L.fail("BIO")
        try:
            reader = L.PEM_read_PrivateKey if private else L.PEM_read_PUBKEY
            p = reader(bio, None, _no_password, None)
            if not p:
                raise L.fail("invalid PEM key")
            return cls(p, private)
        finally:
            L.BIO_free(bio)

    # ---- introspection & export -------------------------------------------------------------
    @property
    def type_name(self) -> str:
        name = lib().get0_type_name(self.ptr)
        return name.decode() if name else "unknown"

    def is_a(self, name: str) -> bool:
        return lib().is_a(self.ptr, name.encode()) == 1

    def _raw(self, getter) -> bytes:
        n = C.c_size_t(0)
        if getter(self.ptr, None, C.byref(n)) != 1:
            raise lib().fail("raw export")
        buf = C.create_string_buffer(n.value)
        if getter(self.ptr, buf, C.byref(n)) != 1:
            raise lib().fail("raw export")
        out = buf.raw[: n.value]
        return out

    def public_raw(self) -> bytes:
        return self._raw(lib().get_raw_public)

    def private_raw(self) -> bytes:
        if not self.has_private:
            raise OpenSSLError("not a private key")
        buf_bytes = self._raw(lib().get_raw_private)
        return buf_bytes

    def octet_param(self, name: str, max_len: int = 256) -> bytes | None:
        buf = C.create_string_buffer(max_len)
        n = C.c_size_t(0)
        if lib().get_octet_param(self.ptr, name.encode(), buf, max_len, C.byref(n)) != 1:
            lib().ERR_clear()
            return None
        out = buf.raw[: n.value]
        _wipe(buf)
        return out

    def _pem(self, private: bool) -> bytes:
        L = lib()
        bio = L.BIO_new(L.BIO_s_mem())
        try:
            if private:
                ok = L.PEM_write_PrivateKey(bio, self.ptr, None, None, 0, None, None)
            else:
                ok = L.PEM_write_PUBKEY(bio, self.ptr)
            if ok != 1:
                raise L.fail("PEM export")
            ptr = C.c_char_p()
            n = L.BIO_ctrl(bio, BIO_CTRL_INFO, 0, C.byref(ptr))
            return C.string_at(ptr, n)
        finally:
            L.BIO_free(bio)

    def public_pem(self) -> bytes:
        return self._pem(False)

    def private_pem(self) -> bytes:
        if not self.has_private:
            raise OpenSSLError("not a private key")
        return self._pem(True)

    # ---- KEM ---------------------------------------------------------------------------------
    def encapsulate(self, params: _Params | None = None) -> tuple[bytes, bytes]:
        """Return ``(ciphertext, shared_secret)``."""
        L = lib()
        L.ERR_clear()
        ctx = L.CTX_new_from_pkey(None, self.ptr, None)
        if not ctx:
            raise L.fail("ctx")
        try:
            if L.encap_init(ctx, params.array() if params else None) != 1:
                raise L.fail("encapsulate init")
            clen, slen = C.c_size_t(0), C.c_size_t(0)
            if L.encap(ctx, None, C.byref(clen), None, C.byref(slen)) != 1:
                raise L.fail("encapsulate size")
            ct, ss = C.create_string_buffer(clen.value), C.create_string_buffer(slen.value)
            if L.encap(ctx, ct, C.byref(clen), ss, C.byref(slen)) != 1:
                raise L.fail("encapsulate")
            result = ct.raw[: clen.value], ss.raw[: slen.value]
            _wipe(ss)
            return result
        finally:
            L.CTX_free(ctx)

    def decapsulate(self, ciphertext: bytes) -> bytes:
        L = lib()
        L.ERR_clear()
        ctx = L.CTX_new_from_pkey(None, self.ptr, None)
        if not ctx:
            raise L.fail("ctx")
        try:
            if L.decap_init(ctx, None) != 1:
                raise L.fail("decapsulate init")
            n = C.c_size_t(0)
            if L.decap(ctx, None, C.byref(n), ciphertext, len(ciphertext)) != 1:
                raise L.fail("decapsulate size")
            out = C.create_string_buffer(n.value)
            if L.decap(ctx, out, C.byref(n), ciphertext, len(ciphertext)) != 1:
                raise L.fail("decapsulate")
            secret = out.raw[: n.value]
            _wipe(out)
            return secret
        finally:
            L.CTX_free(ctx)

    # ---- signatures ----------------------------------------------------------------------------
    def sign(self, message: bytes, params: _Params | None = None) -> bytes:
        L = lib()
        L.ERR_clear()
        alg = L.sig_fetch(None, self.type_name.encode(), None)
        if not alg:
            raise L.fail("signature fetch")
        ctx = L.CTX_new_from_pkey(None, self.ptr, None)
        try:
            if not ctx or L.sign_msg_init(ctx, alg, params.array() if params else None) != 1:
                raise L.fail("sign init")
            n = C.c_size_t(0)
            if L.sign(ctx, None, C.byref(n), message, len(message)) != 1:
                raise L.fail("sign size")
            sig = C.create_string_buffer(n.value)
            if L.sign(ctx, sig, C.byref(n), message, len(message)) != 1:
                raise L.fail("sign")
            return sig.raw[: n.value]
        finally:
            if ctx:
                L.CTX_free(ctx)
            L.sig_free(alg)

    def verify(self, message: bytes, signature: bytes, params: _Params | None = None) -> bool:
        L = lib()
        L.ERR_clear()
        alg = L.sig_fetch(None, self.type_name.encode(), None)
        if not alg:
            raise L.fail("signature fetch")
        ctx = L.CTX_new_from_pkey(None, self.ptr, None)
        try:
            if not ctx or L.verify_msg_init(ctx, alg, params.array() if params else None) != 1:
                raise L.fail("verify init")
            ok = L.verify(ctx, signature, len(signature), message, len(message))
            L.ERR_clear()
            return ok == 1
        finally:
            if ctx:
                L.CTX_free(ctx)
            L.sig_free(alg)


def params() -> _Params:
    """Create an OSSL_PARAM builder (e.g. ``params().octets("seed", d_z)``)."""
    return _Params()


def supports(algorithm: str) -> bool:
    """True if native OpenSSL can instantiate a key context for ``algorithm``."""
    try:
        L = lib()
    except Exception:  # noqa: BLE001 — capability probe
        return False
    ctx = L.CTX_new_from_name(None, algorithm.encode(), None)
    if ctx:
        L.CTX_free(ctx)
        return True
    L.ERR_clear()
    return False
