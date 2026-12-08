"""Cross-provider interoperability: pyca/cryptography <-> native OpenSSL EVP (ctypes).

PEM notes (documented in docs/FORMATS.md): pyca writes and reads the *seed-only* PKCS#8 form of
ML-KEM / ML-DSA private keys. OpenSSL 3.5 reads every form but writes the seed+expanded form by default,
which pyca cannot parse — the engine therefore falls back to the EVP provider for such keys. OpenSSL's
seed-only output (``-provparam ml-kem.output_formats=seed-only``) loads in pyca.
"""

import os
import subprocess

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from latticezero.crypto import engine
from latticezero.native import evp
from latticezero.native.openssl import native

PYCA_KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
PYCA_DSA = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
PKCS8 = (S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())
SPKI = (S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo)


@pytest.mark.parametrize("alg", list(PYCA_KEM))
def test_mlkem_pyca_pem_and_operations_in_evp(alg):
    p = PYCA_KEM[alg].generate()
    n_priv = evp.EvpKey.from_pem(p.private_bytes(*PKCS8), private=True)
    n_pub = evp.EvpKey.from_pem(p.public_key().public_bytes(*SPKI), private=False)
    assert n_priv.public_raw() == n_pub.public_raw() == p.public_key().public_bytes_raw()
    ss, ct = p.public_key().encapsulate()  # pyca encapsulate -> EVP decapsulate
    assert n_priv.decapsulate(ct) == ss
    ct2, ss2 = n_pub.encapsulate()  # EVP encapsulate -> pyca decapsulate
    assert p.decapsulate(ct2) == ss2


@pytest.mark.parametrize("alg", list(PYCA_KEM))
def test_mlkem_evp_pem_and_operations_in_pyca(alg):
    seed = os.urandom(64)
    n = evp.EvpKey.generate(alg, evp.params().octets("seed", seed))
    pub = S.load_pem_public_key(n.public_pem())  # OpenSSL SPKI -> pyca
    assert pub.public_bytes_raw() == n.public_raw()
    ss, ct = pub.encapsulate()
    assert n.decapsulate(ct) == ss
    # OpenSSL's default PKCS#8 (seed + expanded key) loads through the engine (EVP fallback) ...
    eng = engine.load_kem_private(n.private_pem())
    assert eng.algorithm == alg and eng.provider == "openssl-evp"
    assert eng.decapsulate(ct) == ss
    # ... and the seed OpenSSL holds reproduces the identical pyca key.
    assert n.octet_param("seed", 64) == seed
    p = PYCA_KEM[alg].from_seed_bytes(seed)
    ct2, ss2 = n.encapsulate()
    assert p.decapsulate(ct2) == ss2


@pytest.mark.parametrize("alg", list(PYCA_KEM))
def test_mlkem_implicit_rejection_identical_across_providers(alg):
    """A modified ciphertext yields the same pseudo-random rejection key J(z||c) in both providers."""
    seed = os.urandom(64)
    p = PYCA_KEM[alg].from_seed_bytes(seed)
    n = evp.EvpKey.generate(alg, evp.params().octets("seed", seed))
    ss, ct = p.public_key().encapsulate()
    bad = bytearray(ct)
    bad[0] ^= 0x01
    rejected = p.decapsulate(bytes(bad))
    assert rejected != ss and len(rejected) == 32
    assert n.decapsulate(bytes(bad)) == rejected


@pytest.mark.parametrize("alg", list(PYCA_DSA))
def test_mldsa_cross_provider(alg):
    p = PYCA_DSA[alg].generate()
    n_priv = evp.EvpKey.from_pem(p.private_bytes(*PKCS8), private=True)
    n_pub = evp.EvpKey.from_pem(p.public_key().public_bytes(*SPKI), private=False)
    msg = b"interop " + alg.encode()
    assert n_pub.verify(msg, p.sign(msg))  # pyca sign -> EVP verify
    sig = n_priv.sign(msg)  # EVP sign -> pyca verify
    p.public_key().verify(sig, msg)
    with pytest.raises(InvalidSignature):
        p.public_key().verify(sig, msg + b"!")
    assert not n_pub.verify(msg + b"!", sig)

    seed = os.urandom(32)
    n2 = evp.EvpKey.generate(alg, evp.params().octets("seed", seed))
    pub2 = S.load_pem_public_key(n2.public_pem())  # OpenSSL SPKI -> pyca
    pub2.verify(n2.sign(msg), msg)
    assert PYCA_DSA[alg].from_seed_bytes(seed).public_key().public_bytes_raw() == n2.public_raw()
    eng = engine.load_sig_private(n2.private_pem())  # OpenSSL default PKCS#8 -> engine (EVP fallback)
    assert eng.provider == "openssl-evp"
    pub2.verify(eng.sign(msg), msg)


@pytest.mark.parametrize("alg", ["ML-KEM-768", "ML-DSA-65"])
def test_openssl_seed_only_pem_loads_in_pyca(alg):
    bin_ = native().openssl_bin
    if not bin_:
        pytest.skip("openssl CLI >= 3.5 not found")
    n = evp.EvpKey.generate(alg)
    family = "ml-kem" if alg.startswith("ML-KEM") else "ml-dsa"
    out = subprocess.run(
        [bin_, "pkey", "-provparam", f"{family}.output_formats=seed-only"],
        input=n.private_pem(),
        capture_output=True,
        timeout=30,
        check=True,
    ).stdout
    p = S.load_pem_private_key(out, password=None)
    assert p.public_key().public_bytes_raw() == n.public_raw()
    loader = engine.load_kem_private if family == "ml-kem" else engine.load_sig_private
    assert loader(out).provider == "pyca"


def test_engine_prefers_pyca_and_adapters_interoperate(kem_key, sig_key):
    k = kem_key("ML-KEM-768")
    assert k.provider == "pyca"
    as_native = engine._EvpPriv("ML-KEM-768", evp.EvpKey.from_pem(k.pem(), private=True))
    ct, ss = k.public_key().encapsulate()
    assert as_native.decapsulate(ct) == ss
    s = sig_key("ML-DSA-65")
    native_pub = engine._EvpPub("ML-DSA-65", evp.EvpKey.from_pem(s.public_key().pem(), private=False))
    assert native_pub.verify(b"m", s.sign(b"m"))
