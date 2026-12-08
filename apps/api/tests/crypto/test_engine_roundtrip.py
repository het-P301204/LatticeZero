"""Engine-level round trips for every KEM and a representative signature set, plus key-loading negatives."""

import base64

import pytest
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import ec

from latticezero.crypto import engine
from latticezero.crypto.engine import InvalidKeyError

SIGS = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHA2-128s",
    "RSA-PSS-3072",
    "ECDSA-P256",
    "Ed25519",
]


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_kem_roundtrip_via_pem(alg, kem_key):
    k = kem_key(alg)
    pub = engine.load_kem_public(k.public_key().pem(), expected=alg)
    priv = engine.load_kem_private(k.pem(), expected=alg)
    ct, ss = pub.encapsulate()
    spec = engine.SPECS[alg]
    assert len(ct) == spec.ciphertext and len(ss) == spec.shared_secret == 32
    assert len(pub.raw()) == spec.public_key
    assert priv.decapsulate(ct) == ss
    other = kem_key(alg, 1)
    assert other.decapsulate(ct) != ss  # implicit rejection: no error, different secret


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_kem_wrong_length_ciphertext_rejected(alg, kem_key):
    k = kem_key(alg)
    with pytest.raises(engine.InvalidCiphertextError):
        engine.check_kem_ciphertext(alg, b"\x00" * 10)
    with pytest.raises(engine.InvalidCiphertextError):
        k.decapsulate(b"\x00" * (engine.SPECS[alg].ciphertext + 1))


@pytest.mark.parametrize("alg", SIGS)
def test_signature_roundtrip_and_negatives(alg, sig_key):
    k = sig_key(alg)
    pub = engine.load_sig_public(k.public_key().pem(), expected=alg)
    priv = engine.load_sig_private(k.pem(), expected=alg)
    msg = b"LatticeZero document \x00\xff"
    sig = priv.sign(msg)
    if engine.SPECS[alg].signature:
        assert len(sig) == engine.SPECS[alg].signature
    assert pub.verify(msg, sig)
    assert not pub.verify(msg + b".", sig)  # modified document
    bad = bytearray(sig)
    bad[len(bad) // 2] ^= 0x40
    assert not pub.verify(msg, bytes(bad))  # modified signature
    assert not pub.verify(msg, sig[:-1])  # truncated signature
    assert not sig_key(alg, 1).public_key().verify(msg, sig)  # wrong public key


def test_unsupported_algorithms():
    for bad in ("ML-KEM-2048", "Kyber768", "", "X25519"):
        with pytest.raises(engine.UnsupportedAlgorithmError):
            engine.kem_generate(bad)
    with pytest.raises(engine.UnsupportedAlgorithmError):
        engine.sig_generate("ML-KEM-768")


def test_key_loading_negatives(kem_key, sig_key):
    kem = kem_key("ML-KEM-768")
    sig = sig_key("ML-DSA-65")
    with pytest.raises(InvalidKeyError):  # signature key used for KEM
        engine.load_kem_public(sig.public_key().pem())
    with pytest.raises(InvalidKeyError):
        engine.load_kem_private(sig.pem())
    with pytest.raises(InvalidKeyError):  # KEM key used for signatures
        engine.load_sig_private(kem.pem())
    with pytest.raises(InvalidKeyError):  # private key where a public key is expected
        engine.load_kem_public(kem.pem())
    with pytest.raises(InvalidKeyError):  # expected algorithm mismatch
        engine.load_kem_private(kem.pem(), expected="ML-KEM-1024")
    with pytest.raises(InvalidKeyError):  # SLH-DSA key (native) used for KEM
        engine.load_kem_public(sig_key("SLH-DSA-SHA2-128f").public_key().pem())
    p384 = ec.generate_private_key(ec.SECP384R1())  # unsupported curve
    with pytest.raises(InvalidKeyError):
        engine.load_sig_private(p384.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()))


@pytest.mark.parametrize(
    "pem",
    [
        "",
        "not a pem",
        "-----BEGIN PUBLIC KEY-----\nnot base64 !!\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n"  # truncated RSA SPKI
        "-----END PUBLIC KEY-----\n",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        "-----BEGIN PUBLIC KEY-----\n" + "A" * 70000 + "\n-----END PUBLIC KEY-----\n",
    ],
)
def test_malformed_pem(pem):
    with pytest.raises(InvalidKeyError):
        engine.load_kem_public(pem)


def test_encrypted_pem_rejected(sig_key):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    k = ed25519.Ed25519PrivateKey.generate()
    pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(b"pw"))
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")  # gitleaks:allow (prefix check)
    with pytest.raises(InvalidKeyError, match="Encrypted"):
        engine.load_sig_private(pem)


def _spki_with_raw(template_pem: bytes, raw_len: int) -> bytes:
    """Rebuild an ML-KEM SPKI with a public key of the wrong length (DER lengths kept consistent)."""
    der = base64.b64decode(b"".join(ln for ln in template_pem.splitlines() if not ln.startswith(b"-----")))
    alg_id = der[4 : 4 + 2 + der[5]]  # SEQUENCE(30 82 LL LL) then AlgorithmIdentifier (30 len ...)
    bits = b"\x00" + b"\x01" * raw_len

    def tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        enc = bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big"))
        return bytes([tag]) + enc + body

    der2 = tlv(0x30, alg_id + tlv(0x03, bits))
    b64 = base64.encodebytes(der2).decode().replace("\n", "")
    lines = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n".encode()


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_invalid_key_length_rejected(alg, kem_key):
    good = kem_key(alg).public_key().pem()
    n = engine.SPECS[alg].public_key
    assert engine.load_kem_public(_spki_with_raw(good, n)).algorithm == alg  # sanity: builder is right
    for wrong in (n - 1, n + 1):
        with pytest.raises(InvalidKeyError):
            engine.load_kem_public(_spki_with_raw(good, wrong))
        with pytest.raises(InvalidKeyError):
            engine.kem_public_from_raw(alg, b"\x01" * wrong)
