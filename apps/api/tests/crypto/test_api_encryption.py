"""/api/v1/encryption/* — message KEM-DEM encryption."""

import base64

import pytest

from latticezero.config import get_settings
from latticezero.crypto import engine
from latticezero.crypto import package as P

URL = "/api/v1/encryption"
TEXT = "Meet at the lattice — 12:00 ✓"


def encrypt(client, pem, text=TEXT):
    r = client.post(f"{URL}/encrypt", json={"public_key_pem": pem, "plaintext": text})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_encrypt_decrypt_roundtrip(alg, client, api_kem_pair):
    pair = api_kem_pair(alg)
    e = encrypt(client, pair["public_key_pem"])
    pt = TEXT.encode()
    data = base64.b64decode(e["package_b64"])
    assert e["algorithm"] == alg and e["kdf"] == "HKDF-SHA-384" and e["aead"] == "AES-256-GCM"
    assert P.dearmor(e["armored"]) == data
    s = e["sizes"]
    assert s["plaintext"] == len(pt) and s["kem_ciphertext"] == engine.SPECS[alg].ciphertext
    assert s["package"] == len(data) == s["header"] + len(pt) + 16
    assert s["overhead"] == s["package"] - s["plaintext"]
    f = e["fields"]
    assert f["version"] == 1 and f["metadata"]["type"] == "message"
    hdr = s["header"]
    assert base64.b64decode(f["salt_b64"]) == data[24:56]
    assert base64.b64decode(f["nonce_b64"]) == data[56:68]
    assert base64.b64decode(f["kem_ciphertext_b64"]) == data[68 : 68 + s["kem_ciphertext"]]
    assert base64.b64decode(f["ciphertext_b64"]) + base64.b64decode(f["tag_b64"]) == data[hdr:]
    assert len(base64.b64decode(f["tag_b64"])) == 16
    assert set(e["timing_ms"]) == {"encapsulate", "kdf", "encrypt", "total"}
    assert e["timing_ms"]["total"] >= e["timing_ms"]["encapsulate"] > 0

    for package_text in (e["armored"], e["package_b64"]):
        d = client.post(
            f"{URL}/decrypt", json={"private_key_pem": pair["private_key_pem"], "package": package_text}
        )
        assert d.status_code == 200, d.text
        d = d.json()
        assert d["plaintext"] == TEXT and d["algorithm"] == alg and d["authenticated"] is True
        assert d["metadata"] == f["metadata"]
        assert set(d["timing_ms"]) == {"decapsulate", "kdf", "decrypt", "total"}


def _post_decrypt(client, pem, data: bytes):
    return client.post(
        f"{URL}/decrypt", json={"private_key_pem": pem, "package": base64.b64encode(data).decode()}
    )


def test_decrypt_failures(client, api_kem_pair):
    pair, other = api_kem_pair("ML-KEM-768"), api_kem_pair("ML-KEM-1024")
    data = base64.b64decode(encrypt(client, pair["public_key_pem"])["package_b64"])
    tampered = bytearray(data)
    tampered[-20] ^= 1
    tampered_header = bytearray(data)
    tampered_header[30] ^= 1  # salt

    # Wrong key of the same algorithm: implicit rejection -> AEAD failure -> generic error
    fresh = client.post("/api/v1/kem/keygen", json={"algorithm": "ML-KEM-768"}).json()
    cases = [
        (fresh["private_key_pem"], data, 400, "authentication_failed"),
        (pair["private_key_pem"], bytes(tampered), 400, "authentication_failed"),
        (pair["private_key_pem"], bytes(tampered_header), 400, "authentication_failed"),
        (other["private_key_pem"], data, 400, "invalid_key"),
        (pair["private_key_pem"], data[:-1], 400, "malformed_package"),
        (pair["private_key_pem"], data + b"\x00", 400, "malformed_package"),
        (pair["private_key_pem"], b"garbage", 400, "malformed_package"),
    ]
    messages = set()
    for pem, blob, status, code in cases:
        r = _post_decrypt(client, pem, blob)
        assert r.status_code == status and r.json()["error"]["code"] == code, (code, r.text)
        if code == "authentication_failed":
            messages.add(r.json()["error"]["message"])
    assert messages == {P.GENERIC_AUTH_FAILURE}  # wrong key and tampering are indistinguishable

    r = client.post(f"{URL}/decrypt", json={"private_key_pem": pair["private_key_pem"], "package": "%%%"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "malformed_package"


def test_file_package_rejected_by_message_decrypt(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-768")
    r = client.post(
        "/api/v1/files/encrypt",
        files={"file": ("a.txt", b"file data", "text/plain")},
        data={"public_key_pem": pair["public_key_pem"]},
    )
    d = _post_decrypt(client, pair["private_key_pem"], r.content)
    assert d.status_code == 400 and d.json()["error"]["code"] == "malformed_package"


def test_message_limits(client, api_kem_pair):
    pem = api_kem_pair("ML-KEM-768")["public_key_pem"]
    limit = get_settings().max_message_bytes
    r = client.post(f"{URL}/encrypt", json={"public_key_pem": pem, "plaintext": ""})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert (
        client.post(f"{URL}/encrypt", json={"public_key_pem": pem, "plaintext": "a" * limit}).status_code
        == 200
    )
    r = client.post(f"{URL}/encrypt", json={"public_key_pem": pem, "plaintext": "a" * (limit + 1)})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
    # Multi-byte characters count as UTF-8 bytes
    r = client.post(f"{URL}/encrypt", json={"public_key_pem": pem, "plaintext": "é" * (limit // 2 + 1)})
    assert r.status_code == 413


def test_oversized_package_rejected(client, api_kem_pair, monkeypatch):
    pair = api_kem_pair("ML-KEM-768")
    data = base64.b64decode(encrypt(client, pair["public_key_pem"], "x" * 200)["package_b64"])
    monkeypatch.setattr(get_settings(), "max_message_bytes", 100)
    r = _post_decrypt(client, pair["private_key_pem"], data)
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_encrypt_bad_key(client, api_kem_pair):
    r = client.post(
        f"{URL}/encrypt",
        json={"public_key_pem": api_kem_pair("ML-KEM-768")["private_key_pem"], "plaintext": "x"},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_key"
