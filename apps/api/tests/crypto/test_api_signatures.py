"""/api/v1/signatures/* — keygen, sign, verify (JSON + multipart), compare, and .lzsig handling."""

import base64
import hashlib
import json

import pytest

from latticezero.crypto import engine, sigfile

URL = "/api/v1/signatures"
ALGS = [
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
MESSAGE = "I approve release 1.0 — ✓"


def sign(client, pem, message=MESSAGE):
    r = client.post(f"{URL}/sign", json={"private_key_pem": pem, "message": message})
    assert r.status_code == 200, r.text
    return r.json()


def verify(client, pem, message=MESSAGE, **sig):
    r = client.post(f"{URL}/verify", json={"public_key_pem": pem, "message": message, **sig})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("alg", ALGS)
def test_keygen_sign_verify(alg, client, api_sig_pair):
    pair = api_sig_pair(alg)
    spec = engine.SPECS[alg]
    assert pair["algorithm"] == alg and pair["provider"] == engine.provider_for(alg)
    if spec.family == "pqc":
        assert pair["sizes"] == {
            "public_key": spec.public_key,
            "private_key": spec.private_key,
            "signature": spec.signature,
        }
    pub = engine.load_sig_public(pair["public_key_pem"])
    assert pair["fingerprint"] == hashlib.sha256(pub.raw()).hexdigest()
    assert pair["timing_ms"]["keygen"] > 0

    s = sign(client, pair["private_key_pem"])
    msg = MESSAGE.encode()
    sig = base64.b64decode(s["signature_b64"])
    assert s["algorithm"] == alg and s["message_sha256"] == hashlib.sha256(msg).hexdigest()
    assert s["sizes"] == {"message": len(msg), "signature": len(sig)} and s["timing_ms"]["sign"] > 0
    doc = s["signature_file"]
    assert doc == {
        "format": "latticezero-signature",
        "version": 1,
        "algorithm": alg,
        "signature_b64": s["signature_b64"],
        "message_sha256": s["message_sha256"],
        "message_size": len(msg),
        "public_key_fingerprint": pair["fingerprint"],
        "created_at": doc["created_at"],
    }
    assert pub.verify(msg, sig)  # signature is over the raw UTF-8 message bytes

    for kwargs in ({"signature_b64": s["signature_b64"]}, {"signature_file": doc}):
        v = verify(client, pair["public_key_pem"], **kwargs)
        assert v == {
            **v,
            "valid": True,
            "algorithm": alg,
            "message_sha256": s["message_sha256"],
            "public_key_fingerprint": pair["fingerprint"],
            "reason": None,
        }
        assert v["timing_ms"]["verify"] > 0
        bad = verify(client, pair["public_key_pem"], MESSAGE + " ", **kwargs)  # modified document
        assert bad["valid"] is False and bad["reason"]


@pytest.mark.parametrize("alg", ["ML-DSA-65", "SLH-DSA-SHA2-128f", "Ed25519"])
def test_negative_verifications(alg, client, api_sig_pair):
    pair = api_sig_pair(alg)
    s = sign(client, pair["private_key_pem"])
    sig = bytearray(base64.b64decode(s["signature_b64"]))
    sig[len(sig) // 2] ^= 0x01
    modified = base64.b64encode(bytes(sig)).decode()
    assert not verify(client, pair["public_key_pem"], signature_b64=modified)["valid"]

    other = client.post(f"{URL}/keygen", json={"algorithm": alg}).json()  # wrong public key
    v = verify(client, other["public_key_pem"], signature_b64=s["signature_b64"])
    assert not v["valid"] and v["reason"]
    v = verify(client, other["public_key_pem"], signature_file=s["signature_file"])
    assert not v["valid"] and "different public key" in v["reason"]

    doc = dict(s["signature_file"], signature_b64=modified)  # modified signature inside .lzsig
    assert not verify(client, pair["public_key_pem"], signature_file=doc)["valid"]

    # Hash field is informational: a consistent document with a forged hash is still rejected.
    doc = dict(s["signature_file"], message_sha256="0" * 64)
    v = verify(client, pair["public_key_pem"], signature_file=doc)
    assert not v["valid"] and "SHA-256" in v["reason"]
    doc = dict(s["signature_file"], message_size=1)
    assert not verify(client, pair["public_key_pem"], signature_file=doc)["valid"]


def test_algorithm_mismatch(client, api_sig_pair):
    s = sign(client, api_sig_pair("ML-DSA-65")["private_key_pem"])
    v = verify(client, api_sig_pair("ML-DSA-44")["public_key_pem"], signature_file=s["signature_file"])
    assert not v["valid"] and "ML-DSA-65" in v["reason"]
    v = verify(client, api_sig_pair("Ed25519")["public_key_pem"], signature_b64=s["signature_b64"])
    assert not v["valid"]


@pytest.mark.parametrize(
    "doc_edit",
    [
        lambda d: {**d, "format": "other"},
        lambda d: {**d, "version": 2},
        lambda d: {**d, "version": True},
        lambda d: {**d, "algorithm": "DSA-1024"},
        lambda d: {**d, "signature_b64": "@@@"},
        lambda d: {**d, "signature_b64": ""},
        lambda d: {**d, "message_sha256": "XYZ"},
        lambda d: {**d, "message_size": -1},
        lambda d: {**d, "public_key_fingerprint": 5},
        lambda d: {**d, "unexpected": 1},
        lambda d: {k: v for k, v in d.items() if k != "created_at"},
    ],
)
def test_malformed_signature_file(doc_edit, client, api_sig_pair):
    pair = api_sig_pair("Ed25519")
    doc = doc_edit(sign(client, pair["private_key_pem"])["signature_file"])
    r = client.post(
        f"{URL}/verify",
        json={"public_key_pem": pair["public_key_pem"], "message": MESSAGE, "signature_file": doc},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "malformed_signature"


def test_verify_request_validation(client, api_sig_pair):
    pair = api_sig_pair("Ed25519")
    s = sign(client, pair["private_key_pem"])
    base = {"public_key_pem": pair["public_key_pem"], "message": MESSAGE}
    r = client.post(f"{URL}/verify", json=base)  # neither signature form
    assert r.status_code == 422
    r = client.post(
        f"{URL}/verify",
        json={**base, "signature_b64": s["signature_b64"], "signature_file": s["signature_file"]},
    )
    assert r.status_code == 422
    r = client.post(f"{URL}/verify", json={**base, "signature_b64": "not base64!"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "malformed_signature"
    r = client.post(f"{URL}/verify", json={**base, "message": "", "signature_b64": s["signature_b64"]})
    assert r.status_code == 422
    r = client.post(f"{URL}/verify", content=b"{not json", headers={"content-type": "application/json"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.post(f"{URL}/verify", content=b"x", headers={"content-type": "text/plain"})
    assert r.status_code == 415
    r = client.post(
        f"{URL}/verify",
        json={
            **base,
            "public_key_pem": api_sig_pair("ML-DSA-65")["private_key_pem"],
            "signature_b64": s["signature_b64"],
        },
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_key"


def test_sign_request_validation(client, api_sig_pair, api_kem_pair):
    r = client.post(
        f"{URL}/sign", json={"private_key_pem": api_sig_pair("Ed25519")["private_key_pem"], "message": ""}
    )
    assert r.status_code == 422
    r = client.post(
        f"{URL}/sign", json={"private_key_pem": api_kem_pair("ML-KEM-768")["private_key_pem"], "message": "x"}
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_key"
    r = client.post(
        f"{URL}/sign",
        json={
            "private_key_pem": api_sig_pair("Ed25519")["private_key_pem"],
            "message": "a" * (64 * 1024 + 1),
        },
    )
    assert r.status_code == 413
    r = client.post(f"{URL}/keygen", json={"algorithm": "ML-KEM-768"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_algorithm"


@pytest.mark.parametrize("alg", ["ML-DSA-87", "SLH-DSA-SHAKE-128f", "ECDSA-P256"])
def test_multipart_sign_and_verify(alg, client, api_sig_pair):
    pair = api_sig_pair(alg)
    blob = b"%PDF-1.7 binary \x00\x01\x02" * 5000
    r = client.post(
        f"{URL}/sign",
        files={"file": ("../contracts/Q4 contract.pdf", blob, "application/pdf")},
        data={"private_key_pem": pair["private_key_pem"]},
    )
    assert r.status_code == 200, r.text
    s = r.json()
    doc = s["signature_file"]
    assert doc["file_name"] == "Q4 contract.pdf" and doc["message_size"] == len(blob)
    assert s["message_sha256"] == hashlib.sha256(blob).hexdigest()
    lzsig = sigfile.dumps(doc)

    def mp_verify(data, sig_bytes, pem=pair["public_key_pem"]):
        return client.post(
            f"{URL}/verify",
            files={"file": ("doc.pdf", data), "signature": ("doc.lzsig", sig_bytes)},
            data={"public_key_pem": pem},
        )

    v = mp_verify(blob, lzsig)
    assert v.status_code == 200 and v.json()["valid"] is True, v.text
    v = mp_verify(blob[:-1] + b"\x03", lzsig).json()  # modified document (same size)
    assert v["valid"] is False and "SHA-256" in v["reason"]
    v = mp_verify(blob, b"not json")
    assert v.status_code == 400 and v.json()["error"]["code"] == "malformed_signature"
    v = client.post(
        f"{URL}/verify", files={"file": ("doc.pdf", blob)}, data={"public_key_pem": pair["public_key_pem"]}
    )
    assert v.status_code == 422
    v = mp_verify(b"", lzsig)
    assert v.status_code == 422


def test_compare_default(client):
    r = client.post(f"{URL}/compare", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    algs = [x["algorithm"] for x in body["results"]]
    assert len(algs) == 8 and not any(a.startswith("SLH-DSA") and a.endswith("s") for a in algs)
    assert body["message_size"] > 0
    for x in body["results"]:
        assert x["valid"] is True and x["family"] == engine.SPECS[x["algorithm"]].family
        assert x["provider"] == engine.provider_for(x["algorithm"])
        assert all(x["timing_ms"][k] > 0 for k in ("keygen", "sign", "verify"))
        if engine.SPECS[x["algorithm"]].signature:
            assert x["sizes"]["signature"] == engine.SPECS[x["algorithm"]].signature


def test_compare_explicit_and_limits(client):
    r = client.post(
        f"{URL}/compare", json={"algorithms": ["SLH-DSA-SHA2-128s", "Ed25519", "Ed25519"], "message": "hello"}
    )
    assert r.status_code == 200
    body = r.json()
    assert [x["algorithm"] for x in body["results"]] == ["SLH-DSA-SHA2-128s", "Ed25519"]
    assert body["message_size"] == 5 and all(x["valid"] for x in body["results"])
    r = client.post(f"{URL}/compare", json={"algorithms": ["Ed25519"] * 9})
    assert r.status_code == 422
    r = client.post(f"{URL}/compare", json={"algorithms": ["Ed448"]})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_algorithm"


def test_lzsig_document_roundtrip():
    doc = sigfile.build("Ed25519", b"\x01" * 64, b"msg", "a" * 64, file_name="..\\x.txt")
    assert doc["file_name"] == "x.txt"
    parsed = sigfile.parse(json.loads(sigfile.dumps(doc)))
    assert parsed.signature == b"\x01" * 64 and parsed.message_size == 3
    with pytest.raises(sigfile.MalformedSignature):
        sigfile.loads(b'{"format": 1, "format": 2}')
    with pytest.raises(sigfile.MalformedSignature):
        sigfile.loads(b"[" * 100000)


@pytest.mark.parametrize("path", ["keygen", "sign"])
def test_signature_keygen_and_sign_are_rate_limited(client, monkeypatch, path, api_sig_pair):
    from latticezero.security import limiter

    hits = []
    real = limiter.check
    monkeypatch.setattr(
        limiter,
        "check",
        lambda key, bucket, limit, window_s=60.0: hits.append(bucket) or real(key, bucket, limit, window_s),
    )
    if path == "keygen":
        client.post(f"{URL}/keygen", json={"algorithm": "Ed25519"})
    else:
        sign(client, api_sig_pair("Ed25519")["private_key_pem"])
    assert f"signature_{path}" in hits
