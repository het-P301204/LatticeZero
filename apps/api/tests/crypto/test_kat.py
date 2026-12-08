"""Known-answer tests from official NIST ACVP vectors (FIPS 203 / 204 / 205).

Vendored subsets live in ``vectors/`` (see vectors/README.md for source commit and license). Both
providers are exercised where they support the operation: pyca/cryptography (ML-KEM-768/1024, ML-DSA)
and native OpenSSL EVP (all parameter sets, deterministic via OSSL_PARAM ``seed`` / ``ikme``).
"""

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from latticezero.crypto import engine
from latticezero.native import evp
from latticezero.native.openssl import OpenSSLError

from .conftest import load_vectors

KEM = load_vectors("mlkem_fips203.json")
DSA = load_vectors("mldsa_fips204.json")
SLH = load_vectors("slhdsa_fips205.json")

PYCA_KEM = {
    "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
    "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
}
PYCA_DSA = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}

h = bytes.fromhex


def ids(cases):
    return [f"{c['parameterSet']}-tc{c['tcId']}" for c in cases]


def test_vector_inventory():
    """Guard against silently shrinking the vendored KAT set."""
    assert {c["parameterSet"] for c in KEM["keyGen"]} == set(engine.KEM_ALGORITHMS)
    assert {c["parameterSet"] for c in DSA["keyGen"]} == {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
    assert len(SLH["keyGen"]) == 12
    assert any(c["testPassed"] for c in SLH["sigVer"]) and any(not c["testPassed"] for c in SLH["sigVer"])
    assert any(c["parameterSet"].endswith("s") for c in SLH["sigVer"])


# ---------------------------------------------------------------------------------------- ML-KEM


@pytest.mark.parametrize("case", KEM["keyGen"], ids=ids(KEM["keyGen"]))
def test_mlkem_keygen_evp(case):
    seed = h(case["d"]) + h(case["z"])  # FIPS 203 seed d || z
    k = evp.EvpKey.generate(case["parameterSet"], evp.params().octets("seed", seed))
    assert k.public_raw() == h(case["ek"])
    assert k.private_raw() == h(case["dk"])


@pytest.mark.parametrize(
    "case",
    [c for c in KEM["keyGen"] if c["parameterSet"] in PYCA_KEM],
    ids=ids([c for c in KEM["keyGen"] if c["parameterSet"] in PYCA_KEM]),
)
def test_mlkem_keygen_pyca(case):
    priv_cls, _ = PYCA_KEM[case["parameterSet"]]
    k = priv_cls.from_seed_bytes(h(case["d"]) + h(case["z"]))
    assert k.public_key().public_bytes_raw() == h(case["ek"])


@pytest.mark.parametrize("case", KEM["encapsulation"], ids=ids(KEM["encapsulation"]))
def test_mlkem_encapsulation_evp(case):
    pub = evp.EvpKey.from_raw_public(case["parameterSet"], h(case["ek"]))
    ct, ss = pub.encapsulate(evp.params().octets("ikme", h(case["m"])))  # deterministic randomness m
    assert ct == h(case["c"]) and ss == h(case["k"])
    priv = evp.EvpKey.from_raw_private(case["parameterSet"], h(case["dk"]))
    assert priv.decapsulate(h(case["c"])) == h(case["k"])


@pytest.mark.parametrize("case", KEM["decapsulation"], ids=ids(KEM["decapsulation"]))
def test_mlkem_decapsulation_evp_including_implicit_rejection(case):
    """``testPassed: false`` cases carry a modified ciphertext; the expected ``k`` is the implicit
    rejection key J(z || c), so decapsulation must *succeed* and return exactly that value."""
    priv = evp.EvpKey.from_raw_private(case["parameterSet"], h(case["dk"]))
    assert priv.decapsulate(h(case["c"])) == h(case["k"])
    engine.check_kem_ciphertext(case["parameterSet"], h(case["c"]))


@pytest.mark.parametrize("case", KEM["encapsulationKeyCheck"], ids=ids(KEM["encapsulationKeyCheck"]))
def test_mlkem_invalid_encapsulation_key_rejected(case):
    assert case["testPassed"] is False  # coefficients >= q ("noisy linear system values too large")
    alg, ek = case["parameterSet"], h(case["ek"])
    with pytest.raises(OpenSSLError):
        evp.EvpKey.from_raw_public(alg, ek)
    with pytest.raises(engine.InvalidKeyError):
        engine.kem_public_from_raw(alg, ek)
    if alg in PYCA_KEM:
        with pytest.raises(ValueError):
            PYCA_KEM[alg][1].from_public_bytes(ek)


@pytest.mark.parametrize("case", KEM["decapsulationKeyCheck"], ids=ids(KEM["decapsulationKeyCheck"]))
def test_mlkem_invalid_decapsulation_key_rejected(case):
    assert case["testPassed"] is False  # H(ek) inside dk does not match ("modified H")
    with pytest.raises(OpenSSLError):
        evp.EvpKey.from_raw_private(case["parameterSet"], h(case["dk"]))


# ---------------------------------------------------------------------------------------- ML-DSA


@pytest.mark.parametrize("case", DSA["keyGen"], ids=ids(DSA["keyGen"]))
def test_mldsa_keygen_both_providers(case):
    alg, seed = case["parameterSet"], h(case["seed"])
    k = evp.EvpKey.generate(alg, evp.params().octets("seed", seed))
    assert k.public_raw() == h(case["pk"]) and k.private_raw() == h(case["sk"])
    p = PYCA_DSA[alg][0].from_seed_bytes(seed)
    assert p.public_key().public_bytes_raw() == h(case["pk"])


@pytest.mark.parametrize("case", DSA["sigVer"], ids=ids(DSA["sigVer"]))
def test_mldsa_sigver_both_providers(case):
    """External / pure ML-DSA.Verify(pk, M, sig, ctx) — matches ``testPassed`` in both providers."""
    alg = case["parameterSet"]
    pk, msg, ctx, sig = h(case["pk"]), h(case["message"]), h(case["context"]), h(case["signature"])
    pub = PYCA_DSA[alg][1].from_public_bytes(pk)
    try:
        pub.verify(sig, msg, ctx)
        pyca_ok = True
    except InvalidSignature:
        pyca_ok = False
    native_key = evp.EvpKey.from_raw_public(alg, pk)
    native_ok = native_key.verify(msg, sig, evp.params().octets("context-string", ctx))
    assert pyca_ok is case["testPassed"] and native_ok is case["testPassed"], case["reason"]
    if not ctx:  # the engine signs/verifies with an empty context: exercise its adapter too
        assert engine._PycaSigPub(alg, pub).verify(msg, sig) is case["testPassed"]


@pytest.mark.parametrize("case", DSA["sigGen"], ids=ids(DSA["sigGen"]))
def test_mldsa_deterministic_siggen_evp(case):
    k = evp.EvpKey.from_raw_private(case["parameterSet"], h(case["sk"]))
    p = evp.params().integer("deterministic", 1).octets("context-string", h(case["context"]))
    assert k.sign(h(case["message"]), p) == h(case["signature"])


# ---------------------------------------------------------------------------------------- SLH-DSA


@pytest.mark.parametrize("case", SLH["keyGen"], ids=ids(SLH["keyGen"]))
def test_slhdsa_keygen_evp(case):
    seed = h(case["skSeed"]) + h(case["skPrf"]) + h(case["pkSeed"])
    k = evp.EvpKey.generate(case["parameterSet"], evp.params().octets("seed", seed))
    assert k.public_raw() == h(case["pk"]) and k.private_raw() == h(case["sk"])


@pytest.mark.parametrize("case", SLH["sigVer"], ids=ids(SLH["sigVer"]))
def test_slhdsa_sigver_evp(case):
    alg = case["parameterSet"]
    k = evp.EvpKey.from_raw_public(alg, h(case["pk"]))
    ok = k.verify(
        h(case["message"]), h(case["signature"]), evp.params().octets("context-string", h(case["context"]))
    )
    assert ok is case["testPassed"], case["reason"]
    if case["testPassed"]:  # flipping any byte must break an officially valid signature
        sig = bytearray(h(case["signature"]))
        sig[len(sig) // 2] ^= 1
        assert not k.verify(
            h(case["message"]), bytes(sig), evp.params().octets("context-string", h(case["context"]))
        )
