"""LatticeZero cryptographic engine — provider registry and uniform algorithm interfaces.

Provider policy (docs/ARCHITECTURE.md D1):
  * ``pyca``        — pyca/cryptography (maintained bindings) whenever it supports the algorithm.
  * ``openssl-evp`` — native OpenSSL >= 3.5 EVP via ctypes for ML-KEM-512 and SLH-DSA.

No primitive is implemented here. Callers time operations themselves (routers / benchmarks).
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Literal, Protocol

from cryptography import __version__ as PYCA_VERSION
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _pyca_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..native import evp
from ..native.openssl import NativeUnavailable, OpenSSLError, native

Category = Literal["kem", "signature", "key_agreement", "symmetric", "kdf"]
Family = Literal["pqc", "classical"]


class CryptoError(ValueError):
    """Base error. ``code`` maps to the API error code; messages never contain secret material."""

    code = "crypto_error"


class UnsupportedAlgorithmError(CryptoError):
    code = "unsupported_algorithm"


class InvalidKeyError(CryptoError):
    code = "invalid_key"


class InvalidCiphertextError(CryptoError):
    code = "invalid_ciphertext"


class AuthenticationFailed(CryptoError):
    code = "authentication_failed"


# ----------------------------------------------------------------------------------------------
# Algorithm catalogue (reference sizes from FIPS 203 Table 3, FIPS 204 Table 2, FIPS 205 Table 2)
# ----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class AlgSpec:
    id: str
    category: Category
    family: Family
    standard: str
    security_category: int | None = None
    public_key: int | None = None
    private_key: int | None = None
    ciphertext: int | None = None
    signature: int | None = None
    shared_secret: int | None = None
    size_source: str | None = None


_SLH = {
    "128s": (1, 32, 64, 7856),
    "128f": (1, 32, 64, 17088),
    "192s": (3, 48, 96, 16224),
    "192f": (3, 48, 96, 35664),
    "256s": (5, 64, 128, 29792),
    "256f": (5, 64, 128, 49856),
}

_KEM_REF, _DSA_REF = "FIPS 203 Table 3", "FIPS 204 Table 2"

SPECS: dict[str, AlgSpec] = {
    "ML-KEM-512": AlgSpec("ML-KEM-512", "kem", "pqc", "FIPS 203", 1, 800, 1632, 768, None, 32, _KEM_REF),
    "ML-KEM-768": AlgSpec("ML-KEM-768", "kem", "pqc", "FIPS 203", 3, 1184, 2400, 1088, None, 32, _KEM_REF),
    "ML-KEM-1024": AlgSpec("ML-KEM-1024", "kem", "pqc", "FIPS 203", 5, 1568, 3168, 1568, None, 32, _KEM_REF),
    "ML-DSA-44": AlgSpec(
        "ML-DSA-44", "signature", "pqc", "FIPS 204", 2, 1312, 2560, None, 2420, None, _DSA_REF
    ),
    "ML-DSA-65": AlgSpec(
        "ML-DSA-65", "signature", "pqc", "FIPS 204", 3, 1952, 4032, None, 3309, None, _DSA_REF
    ),
    "ML-DSA-87": AlgSpec(
        "ML-DSA-87", "signature", "pqc", "FIPS 204", 5, 2592, 4896, None, 4627, None, _DSA_REF
    ),
    **{
        f"SLH-DSA-{h}-{p}": AlgSpec(
            f"SLH-DSA-{h}-{p}", "signature", "pqc", "FIPS 205", c, pk, sk, None, sig, None, "FIPS 205 Table 2"
        )
        for h in ("SHA2", "SHAKE")
        for p, (c, pk, sk, sig) in _SLH.items()
    },
    "RSA-PSS-3072": AlgSpec("RSA-PSS-3072", "signature", "classical", "RFC 8017 / FIPS 186-5"),
    "ECDSA-P256": AlgSpec("ECDSA-P256", "signature", "classical", "FIPS 186-5"),
    "Ed25519": AlgSpec("Ed25519", "signature", "classical", "RFC 8032 / FIPS 186-5"),
    "X25519": AlgSpec("X25519", "key_agreement", "classical", "RFC 7748"),
    "ECDH-P256": AlgSpec("ECDH-P256", "key_agreement", "classical", "SP 800-56A"),
    "AES-128-GCM": AlgSpec("AES-128-GCM", "symmetric", "classical", "FIPS 197 / SP 800-38D"),
    "AES-256-GCM": AlgSpec("AES-256-GCM", "symmetric", "classical", "FIPS 197 / SP 800-38D"),
    "ChaCha20-Poly1305": AlgSpec("ChaCha20-Poly1305", "symmetric", "classical", "RFC 8439"),
    "HKDF-SHA-384": AlgSpec("HKDF-SHA-384", "kdf", "classical", "RFC 5869 / SP 800-56C"),
}

KEM_ALGORITHMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
PQC_SIGNATURE_ALGORITHMS = [a for a, s in SPECS.items() if s.category == "signature" and s.family == "pqc"]
CLASSICAL_SIGNATURE_ALGORITHMS = ["RSA-PSS-3072", "ECDSA-P256", "Ed25519"]
SIGNATURE_ALGORITHMS = PQC_SIGNATURE_ALGORITHMS + CLASSICAL_SIGNATURE_ALGORITHMS
DEFAULT_KEM = "ML-KEM-768"
DEFAULT_SIGNATURE = "ML-DSA-65"

_PYCA_KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
_PYCA_KEM_PUB = {"ML-KEM-768": mlkem.MLKEM768PublicKey, "ML-KEM-1024": mlkem.MLKEM1024PublicKey}
_PYCA_DSA = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
_PYCA_DSA_PUB = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}


def provider_for(algorithm: str) -> str:
    """Return the provider id used for ``algorithm`` (pyca preferred)."""
    if algorithm not in SPECS:
        raise UnsupportedAlgorithmError(f"Unsupported algorithm: {algorithm}")
    if algorithm in _PYCA_KEM or algorithm in _PYCA_DSA or SPECS[algorithm].family == "classical":
        return "pyca"
    return "openssl-evp"


def is_available(algorithm: str) -> bool:
    prov = provider_for(algorithm)
    if prov == "pyca":
        return True
    return native().available and evp.supports(algorithm)


def providers_info() -> list[dict]:
    n = native()
    return [
        {
            "id": "pyca",
            "name": "pyca/cryptography",
            "version": PYCA_VERSION,
            "backend": _pyca_backend.openssl_version_text(),
            "available": True,
            "error": None,
        },
        {
            "id": "openssl-evp",
            "name": "OpenSSL EVP (native)",
            "version": n.version_text if n.available else None,
            # File name only: the full path can contain a user name.
            "backend": os.path.basename(n.libcrypto_path) if n.libcrypto_path else None,
            "available": n.available,
            "error": n.error,
        },
    ]


def _require(algorithm: str, category: Category) -> AlgSpec:
    spec = SPECS.get(algorithm)
    if spec is None or spec.category != category:
        raise UnsupportedAlgorithmError(f"Unsupported {category} algorithm: {algorithm}")
    if not is_available(algorithm):
        raise UnsupportedAlgorithmError(f"{algorithm} is not available: native OpenSSL >= 3.5 is required")
    return spec


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def secret_fingerprint(secret: bytes) -> str:
    """Comparable, non-reversible tag for a shared secret (first 16 hex of a labelled SHA-256)."""
    return hashlib.sha256(b"latticezero/fp/v1" + secret).hexdigest()[:16]


def _evp_call(fn, *args):
    try:
        return fn(*args)
    except NativeUnavailable as exc:
        raise UnsupportedAlgorithmError(str(exc)) from exc


# ----------------------------------------------------------------------------------------------
# Uniform key interfaces
# ----------------------------------------------------------------------------------------------


class PublicKey(Protocol):
    algorithm: str
    provider: str

    def raw(self) -> bytes: ...
    def pem(self) -> bytes: ...


class KemPublicKey(PublicKey, Protocol):
    def encapsulate(self) -> tuple[bytes, bytes]:
        """Return ``(ciphertext, shared_secret)``."""
        ...


class KemPrivateKey(Protocol):
    algorithm: str
    provider: str

    def decapsulate(self, ciphertext: bytes) -> bytes: ...
    def public_key(self) -> KemPublicKey: ...
    def pem(self) -> bytes: ...


class SigPublicKey(PublicKey, Protocol):
    def verify(self, message: bytes, signature: bytes) -> bool: ...


class SigPrivateKey(Protocol):
    algorithm: str
    provider: str

    def sign(self, message: bytes) -> bytes: ...
    def public_key(self) -> SigPublicKey: ...
    def pem(self) -> bytes: ...


_PEM_PUB = (serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
_PEM_PRIV = (serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


# ---- pyca adapters ------------------------------------------------------------------------------


class _PycaKemPub:
    provider = "pyca"

    def __init__(self, algorithm: str, key) -> None:
        self.algorithm, self._k = algorithm, key

    def encapsulate(self) -> tuple[bytes, bytes]:
        ss, ct = self._k.encapsulate()  # pyca returns (shared_secret, ciphertext)
        return ct, ss

    def raw(self) -> bytes:
        return self._k.public_bytes_raw()

    def pem(self) -> bytes:
        return self._k.public_bytes(*_PEM_PUB)


class _PycaKemPriv:
    provider = "pyca"

    def __init__(self, algorithm: str, key) -> None:
        self.algorithm, self._k = algorithm, key

    def decapsulate(self, ciphertext: bytes) -> bytes:
        try:
            return self._k.decapsulate(ciphertext)
        except ValueError as exc:
            raise InvalidCiphertextError(f"Invalid {self.algorithm} ciphertext") from exc

    def public_key(self) -> _PycaKemPub:
        return _PycaKemPub(self.algorithm, self._k.public_key())

    def pem(self) -> bytes:
        return self._k.private_bytes(*_PEM_PRIV)


class _PycaSigPub:
    provider = "pyca"

    def __init__(self, algorithm: str, key) -> None:
        self.algorithm, self._k = algorithm, key

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            if self.algorithm == "RSA-PSS-3072":
                self._k.verify(signature, message, _pss(), hashes.SHA256())
            elif self.algorithm == "ECDSA-P256":
                self._k.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            else:  # ML-DSA (empty context) and Ed25519
                self._k.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def raw(self) -> bytes:
        if self.algorithm == "RSA-PSS-3072":
            return self._k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        if self.algorithm == "ECDSA-P256":
            return self._k.public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        return self._k.public_bytes_raw()

    def pem(self) -> bytes:
        return self._k.public_bytes(*_PEM_PUB)


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


class _PycaSigPriv:
    provider = "pyca"

    def __init__(self, algorithm: str, key) -> None:
        self.algorithm, self._k = algorithm, key

    def sign(self, message: bytes) -> bytes:
        if self.algorithm == "RSA-PSS-3072":
            return self._k.sign(message, _pss(), hashes.SHA256())
        if self.algorithm == "ECDSA-P256":
            return self._k.sign(message, ec.ECDSA(hashes.SHA256()))
        return self._k.sign(message)

    def public_key(self) -> _PycaSigPub:
        return _PycaSigPub(self.algorithm, self._k.public_key())

    def pem(self) -> bytes:
        return self._k.private_bytes(*_PEM_PRIV)


# ---- native EVP adapters ------------------------------------------------------------------------


class _EvpPub:
    provider = "openssl-evp"

    def __init__(self, algorithm: str, key: evp.EvpKey) -> None:
        self.algorithm, self._k = algorithm, key

    def encapsulate(self) -> tuple[bytes, bytes]:
        return _evp_call(self._k.encapsulate)

    def verify(self, message: bytes, signature: bytes) -> bool:
        return _evp_call(self._k.verify, message, signature)

    def raw(self) -> bytes:
        return self._k.public_raw()

    def pem(self) -> bytes:
        return self._k.public_pem()


class _EvpPriv:
    provider = "openssl-evp"

    def __init__(self, algorithm: str, key: evp.EvpKey) -> None:
        self.algorithm, self._k = algorithm, key

    def decapsulate(self, ciphertext: bytes) -> bytes:
        try:
            return _evp_call(self._k.decapsulate, ciphertext)
        except OpenSSLError as exc:
            raise InvalidCiphertextError(f"Invalid {self.algorithm} ciphertext") from exc

    def sign(self, message: bytes) -> bytes:
        return _evp_call(self._k.sign, message)

    def public_key(self) -> _EvpPub:
        return _EvpPub(self.algorithm, evp.EvpKey.from_raw_public(self.algorithm, self._k.public_raw()))

    def pem(self) -> bytes:
        return self._k.private_pem()

    def private_raw(self) -> bytes:
        return self._k.private_raw()


# ----------------------------------------------------------------------------------------------
# Key generation & loading
# ----------------------------------------------------------------------------------------------


def kem_generate(algorithm: str = DEFAULT_KEM) -> KemPrivateKey:
    _require(algorithm, "kem")
    if algorithm in _PYCA_KEM:
        return _PycaKemPriv(algorithm, _PYCA_KEM[algorithm].generate())
    return _EvpPriv(algorithm, _evp_call(evp.EvpKey.generate, algorithm))


def sig_generate(algorithm: str = DEFAULT_SIGNATURE) -> SigPrivateKey:
    _require(algorithm, "signature")
    if algorithm in _PYCA_DSA:
        return _PycaSigPriv(algorithm, _PYCA_DSA[algorithm].generate())
    if algorithm == "RSA-PSS-3072":
        return _PycaSigPriv(algorithm, rsa.generate_private_key(public_exponent=65537, key_size=3072))
    if algorithm == "ECDSA-P256":
        return _PycaSigPriv(algorithm, ec.generate_private_key(ec.SECP256R1()))
    if algorithm == "Ed25519":
        return _PycaSigPriv(algorithm, ed25519.Ed25519PrivateKey.generate())
    return _EvpPriv(algorithm, _evp_call(evp.EvpKey.generate, algorithm))


_MAX_PEM = 64 * 1024


def _pem_bytes(pem: str | bytes) -> bytes:
    data = pem.encode() if isinstance(pem, str) else pem
    data = data.strip()
    if len(data) > _MAX_PEM or not data.startswith(b"-----BEGIN "):
        raise InvalidKeyError("Key must be a PEM-encoded SPKI public key or PKCS#8 private key")
    if b"ENCRYPTED" in data.split(b"\n", 1)[0]:
        raise InvalidKeyError("Encrypted private keys are not supported; export an unencrypted PKCS#8 key")
    return data + b"\n"


def _identify_pyca(key) -> str | None:
    for table in (_PYCA_KEM, _PYCA_KEM_PUB, _PYCA_DSA, _PYCA_DSA_PUB):
        for name, cls in table.items():
            if isinstance(key, cls):
                return name
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "RSA-PSS-3072" if key.key_size == 3072 else None
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "ECDSA-P256" if isinstance(key.curve, ec.SECP256R1) else None
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "Ed25519"
    return None


# Any PQC key pyca cannot parse (e.g. ML-KEM-512, SLH-DSA, or an OpenSSL expanded-only PKCS#8)
# is handled by the native EVP adapter.
_EVP_NAMES = [a for a, s in SPECS.items() if s.family == "pqc"]


def _load(pem: str | bytes, private: bool, category: Category, expected: str | None):
    data = _pem_bytes(pem)
    algorithm: str | None = None
    key = None
    try:
        key = (
            serialization.load_pem_private_key(data, password=None)
            if private
            else serialization.load_pem_public_key(data)
        )
        algorithm = _identify_pyca(key)
    except UnsupportedAlgorithm:
        key = None
    except (ValueError, TypeError) as exc:
        if b"PRIVATE KEY" in data and not private:
            raise InvalidKeyError("Expected a public key but received a private key") from exc
        key = None
    if key is not None and algorithm is not None:
        if provider_for(algorithm) != "pyca":
            key = None  # handled natively below
        else:
            if SPECS[algorithm].category != category:
                raise InvalidKeyError(f"{algorithm} key cannot be used for {category}")
            if expected and expected != algorithm:
                raise InvalidKeyError(f"Expected a {expected} key but received {algorithm}")
            if category == "kem":
                return (_PycaKemPriv if private else _PycaKemPub)(algorithm, key)
            return (_PycaSigPriv if private else _PycaSigPub)(algorithm, key)
    elif key is not None:
        raise InvalidKeyError("Unsupported key type for this operation")
    # Native fallback (ML-KEM-512, SLH-DSA)
    try:
        k = _evp_call(evp.EvpKey.from_pem, data, private)
    except OpenSSLError as exc:
        raise InvalidKeyError("Invalid or unsupported PEM key") from exc
    name = next((n for n in _EVP_NAMES if k.is_a(n)), None)
    if name is None:
        raise InvalidKeyError(f"Unsupported key type: {k.type_name}")
    if SPECS[name].category != category:
        raise InvalidKeyError(f"{name} key cannot be used for {category}")
    if expected and expected != name:
        raise InvalidKeyError(f"Expected a {expected} key but received {name}")
    return _EvpPriv(name, k) if private else _EvpPub(name, k)


def load_kem_public(pem: str | bytes, expected: str | None = None) -> KemPublicKey:
    return _load(pem, False, "kem", expected)


def load_kem_private(pem: str | bytes, expected: str | None = None) -> KemPrivateKey:
    return _load(pem, True, "kem", expected)


def load_sig_public(pem: str | bytes, expected: str | None = None) -> SigPublicKey:
    return _load(pem, False, "signature", expected)


def load_sig_private(pem: str | bytes, expected: str | None = None) -> SigPrivateKey:
    return _load(pem, True, "signature", expected)


def kem_public_from_raw(algorithm: str, raw: bytes) -> KemPublicKey:
    spec = _require(algorithm, "kem")
    if len(raw) != spec.public_key:
        raise InvalidKeyError(f"{algorithm} public keys are {spec.public_key} bytes, got {len(raw)}")
    if algorithm in _PYCA_KEM_PUB:
        try:
            return _PycaKemPub(algorithm, _PYCA_KEM_PUB[algorithm].from_public_bytes(raw))
        except ValueError as exc:
            raise InvalidKeyError(f"Invalid {algorithm} public key") from exc
    try:
        return _EvpPub(algorithm, _evp_call(evp.EvpKey.from_raw_public, algorithm, raw))
    except OpenSSLError as exc:
        raise InvalidKeyError(f"Invalid {algorithm} public key") from exc


def check_kem_ciphertext(algorithm: str, ciphertext: bytes) -> None:
    spec = _require(algorithm, "kem")
    if len(ciphertext) != spec.ciphertext:
        raise InvalidCiphertextError(
            f"{algorithm} ciphertexts are {spec.ciphertext} bytes, got {len(ciphertext)}"
        )


def private_key_sizes(algorithm: str) -> dict:
    """Reference private key sizes: FIPS expanded size and seed size where defined."""
    seed = 64 if algorithm.startswith("ML-KEM") else 32 if algorithm.startswith("ML-DSA") else None
    return {"expanded": SPECS[algorithm].private_key, "seed": seed}


# ----------------------------------------------------------------------------------------------
# Symmetric primitives and KDF (pyca)
# ----------------------------------------------------------------------------------------------

GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16


def hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(algorithm: str, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None) -> bytes:
    """Return ciphertext || tag."""
    return _aead(algorithm, key).encrypt(nonce, plaintext, aad)


def aead_decrypt(algorithm: str, key: bytes, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
    try:
        return _aead(algorithm, key).decrypt(nonce, data, aad)
    except InvalidTag as exc:
        raise AuthenticationFailed("Authentication failed: wrong key or modified data") from exc


def _aead(algorithm: str, key: bytes):
    if algorithm in ("AES-128-GCM", "AES-256-GCM"):
        expected = 16 if algorithm == "AES-128-GCM" else 32
        if len(key) != expected:
            raise CryptoError(f"{algorithm} requires a {expected}-byte key")
        return AESGCM(key)
    if algorithm == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(key)
    raise UnsupportedAlgorithmError(f"Unsupported AEAD: {algorithm}")


def random_bytes(n: int) -> bytes:
    """CSPRNG (os.urandom → OS kernel CSPRNG)."""
    return os.urandom(n)


# ----------------------------------------------------------------------------------------------
# Classical key agreement (benchmarks / comparison only)
# ----------------------------------------------------------------------------------------------


def key_agreement_generate(algorithm: str):
    _require(algorithm, "key_agreement")
    if algorithm == "X25519":
        return x25519.X25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


def key_agreement_public_raw(algorithm: str, private) -> bytes:
    pub = private.public_key()
    if algorithm == "X25519":
        return pub.public_bytes_raw()
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_agreement_derive(algorithm: str, private, peer_public) -> bytes:
    if algorithm == "X25519":
        return private.exchange(peer_public)
    return private.exchange(ec.ECDH(), peer_public)
