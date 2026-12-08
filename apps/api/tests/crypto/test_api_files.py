"""/api/v1/files/* — multipart file encryption, decryption and inspection."""

import base64
import hashlib
import json
import tempfile

import pytest
import starlette.formparsers as formparsers

from latticezero.config import get_settings
from latticezero.crypto import engine
from latticezero.crypto import package as P

URL = "/api/v1/files"


def result(r) -> dict:
    return json.loads(base64.b64decode(r.headers["x-lz-result"]))


def enc(client, pem, data, name="report.pdf", ctype="application/pdf"):
    return client.post(f"{URL}/encrypt", files={"file": (name, data, ctype)}, data={"public_key_pem": pem})


def dec(client, pem, package_bytes, name="report.pdf.lzero"):
    return client.post(
        f"{URL}/decrypt",
        files={"file": (name, package_bytes, "application/octet-stream")},
        data={"private_key_pem": pem},
    )


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_file_roundtrip(alg, client, api_kem_pair):
    pair = api_kem_pair(alg)
    blob = bytes(range(256)) * 1000
    r = enc(client, pair["public_key_pem"], blob)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"] == (
        "attachment; filename=\"report.pdf.lzero\"; filename*=UTF-8''report.pdf.lzero"
    )
    res = result(r)
    assert res["algorithm"] == alg and res["original_name"] == "report.pdf"
    assert res["original_size"] == len(blob) and res["package_size"] == len(r.content)
    assert res["sha256"] == hashlib.sha256(blob).hexdigest()
    assert set(res["timing_ms"]) == {"encapsulate", "kdf", "encrypt", "total"}
    assert r.content[:8] == P.MAGIC and blob not in r.content

    d = dec(client, pair["private_key_pem"], r.content)
    assert d.status_code == 200, d.text
    assert d.content == blob and d.headers["content-type"] == "application/octet-stream"
    assert d.headers["content-disposition"] == (
        "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
    )
    dres = result(d)
    assert dres == {
        **dres,
        "algorithm": alg,
        "original_name": "report.pdf",
        "original_size": len(blob),
        "sha256": res["sha256"],
        "integrity_verified": True,
    }
    assert set(dres["timing_ms"]) == {"decapsulate", "kdf", "decrypt", "total"}


def test_hostile_and_unicode_filenames(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-768")
    r = enc(client, pair["public_key_pem"], b"x", name="../../.ssh/Résumé‮ 2026.pdf", ctype="text/html")
    assert r.status_code == 200
    res = result(r)
    assert res["original_name"] == "Résumé 2026.pdf"
    cd = r.headers["content-disposition"]
    assert (
        'filename="Resume 2026.pdf.lzero"' in cd
        and "filename*=UTF-8''R%C3%A9sum%C3%A9%202026.pdf.lzero" in cd
    )
    meta = client.post(f"{URL}/inspect", files={"file": ("x.lzero", r.content)}).json()["metadata"]
    assert meta["original_name"] == "Résumé 2026.pdf" and meta["content_type"] == "text/html"
    d = dec(client, pair["private_key_pem"], r.content)
    assert d.headers["content-type"] == "application/octet-stream"  # never served as the stored type
    assert "R%C3%A9sum%C3%A9%202026.pdf" in d.headers["content-disposition"]


def test_large_upload_stays_in_memory(client, api_kem_pair, monkeypatch):
    """Starlette spools file parts > 1 MiB to disk by default; the file routers must not."""
    rolled = []

    class SpyFile(tempfile.SpooledTemporaryFile):
        def rollover(self):
            rolled.append(self._max_size)
            super().rollover()

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", SpyFile)
    pair = api_kem_pair("ML-KEM-768")
    blob = b"\xab" * (3 * 1024 * 1024)
    r = enc(client, pair["public_key_pem"], blob)
    assert r.status_code == 200
    d = dec(client, pair["private_key_pem"], r.content)
    assert d.content == blob
    assert rolled == []


def test_inspect(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-1024")
    blob = b"inspect me"
    r = enc(client, pair["public_key_pem"], blob, name="notes.txt", ctype="text/plain")
    i = client.post(f"{URL}/inspect", files={"file": ("notes.txt.lzero", r.content)})
    assert i.status_code == 200, i.text
    i = i.json()
    assert set(i) == {
        "version",
        "algorithm",
        "kdf",
        "aead",
        "kem_ciphertext_size",
        "salt_b64",
        "nonce_b64",
        "metadata",
        "payload_size",
        "header_size",
        "total_size",
    }
    assert i["version"] == 1 and i["algorithm"] == "ML-KEM-1024"
    assert i["kdf"] == "HKDF-SHA-384" and i["aead"] == "AES-256-GCM" and i["kem_ciphertext_size"] == 1568
    assert len(base64.b64decode(i["salt_b64"])) == 32 and len(base64.b64decode(i["nonce_b64"])) == 12
    assert i["payload_size"] == len(blob) + 16 and i["total_size"] == len(r.content)
    assert i["header_size"] + i["payload_size"] == i["total_size"]
    assert i["metadata"]["sha256"] == hashlib.sha256(blob).hexdigest()
    for bad in (b"not a package", r.content + b"x", r.content[:-3]):
        b = client.post(f"{URL}/inspect", files={"file": ("x.lzero", bad)})
        assert b.status_code == 400 and b.json()["error"]["code"] == "malformed_package"


def test_decrypt_failures(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-768")
    good = enc(client, pair["public_key_pem"], b"secret file").content
    flipped = bytearray(good)
    flipped[-1] ^= 1  # tag
    meta_flip = bytearray(good)
    meta_flip[good.index(b'"created_at":"') + 14] = ord("1")  # authenticated metadata
    fresh = client.post("/api/v1/kem/keygen", json={"algorithm": "ML-KEM-768"}).json()
    msg_pkg = base64.b64decode(
        client.post(
            "/api/v1/encryption/encrypt", json={"public_key_pem": pair["public_key_pem"], "plaintext": "hi"}
        ).json()["package_b64"]
    )
    cases = [
        (pair["private_key_pem"], bytes(flipped), "authentication_failed"),
        (pair["private_key_pem"], bytes(meta_flip), "authentication_failed"),
        (fresh["private_key_pem"], good, "authentication_failed"),
        (api_kem_pair("ML-KEM-512")["private_key_pem"], good, "invalid_key"),
        (pair["private_key_pem"], good[:-5], "malformed_package"),
        (pair["private_key_pem"], good + b"\n", "malformed_package"),
        (pair["private_key_pem"], msg_pkg, "malformed_package"),
        ("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", good, "invalid_key"),
    ]
    for pem, blob, code in cases:
        r = dec(client, pem, blob)
        assert r.status_code == 400 and r.json()["error"]["code"] == code, (code, r.text)
        assert "x-lz-result" not in r.headers


def test_request_validation(client, api_kem_pair):
    pem = api_kem_pair("ML-KEM-768")["public_key_pem"]
    r = enc(client, pem, b"")
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.post(f"{URL}/encrypt", files={"file": ("a.txt", b"x")})
    assert r.status_code == 422 and r.json()["error"]["details"]["fields"][0]["loc"] == [
        "body",
        "public_key_pem",
    ]
    r = client.post(f"{URL}/encrypt", files={"public_key_pem": (None, pem)})  # multipart without the file
    assert r.status_code == 422 and r.json()["error"]["details"]["fields"][0]["loc"] == ["body", "file"]
    r = client.post(f"{URL}/encrypt", data={"public_key_pem": pem})  # urlencoded
    assert r.status_code == 415
    r = client.post(f"{URL}/encrypt", json={"public_key_pem": pem})
    assert r.status_code == 415
    r = client.post(
        f"{URL}/encrypt", content=b"--x\r\nbroken", headers={"content-type": "multipart/form-data"}
    )
    assert r.status_code == 400


def test_file_size_limit(client, api_kem_pair, monkeypatch):
    pair = api_kem_pair("ML-KEM-768")
    good = enc(client, pair["public_key_pem"], b"y" * 2000).content
    monkeypatch.setattr(get_settings(), "max_file_bytes", 1000)
    assert enc(client, pair["public_key_pem"], b"y" * 1000).status_code == 200
    r = enc(client, pair["public_key_pem"], b"y" * 1001)
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
    r = dec(client, pair["private_key_pem"], good)
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
