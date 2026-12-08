"""/api/v1/kem/* — keygen, encapsulate, decapsulate."""

import base64
import hashlib

import pytest
from sqlalchemy import select

from latticezero.config import get_settings
from latticezero.crypto import engine
from latticezero.models import ActivityEvent
from latticezero.store import get_app_settings, set_app_settings

URL = "/api/v1/kem"


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_keygen_shape(alg, client, api_kem_pair):
    r = api_kem_pair(alg)
    spec = engine.SPECS[alg]
    raw = base64.b64decode(r["public_key_b64"])
    assert r["algorithm"] == alg and r["provider"] == engine.provider_for(alg)
    assert r["fingerprint"] == hashlib.sha256(raw).hexdigest()
    assert r["sizes"] == {
        "public_key": spec.public_key,
        "private_key": spec.private_key,
        "ciphertext": spec.ciphertext,
        "shared_secret": 32,
    }
    assert len(raw) == spec.public_key
    assert r["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----")
    assert r["private_key_pem"].startswith("-----BEGIN PRIVATE KEY-----")
    assert r["timing_ms"]["keygen"] > 0
    assert engine.load_kem_private(r["private_key_pem"]).public_key().raw() == raw


def test_keygen_defaults_and_unsupported(client):
    for kwargs in ({}, {"json": {}}, {"json": {"algorithm": None}}):
        r = client.post(f"{URL}/keygen", **kwargs)
        assert r.status_code == 200 and r.json()["algorithm"] == "ML-KEM-768"
    r = client.post(f"{URL}/keygen", json={"algorithm": "Kyber-SECRET-768"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_algorithm"
    assert "SECRET" not in r.text
    r = client.post(f"{URL}/keygen", json={"algorithm": "ML-DSA-65"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_algorithm"


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_encapsulate_decapsulate(alg, client, api_kem_pair):
    pair = api_kem_pair(alg)
    e = client.post(f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"]})
    assert e.status_code == 200, e.text
    e = e.json()
    assert e["algorithm"] == alg and e["shared_secret_b64"] is None
    assert e["sizes"] == {"ciphertext": engine.SPECS[alg].ciphertext, "shared_secret": 32}
    assert len(e["secret_fingerprint"]) == 16 and e["timing_ms"]["encapsulate"] > 0
    d = client.post(
        f"{URL}/decapsulate",
        json={"private_key_pem": pair["private_key_pem"], "ciphertext_b64": e["ciphertext_b64"]},
    ).json()
    assert d["algorithm"] == alg and d["secret_fingerprint"] == e["secret_fingerprint"]
    assert d["shared_secret_b64"] is None and d["timing_ms"]["decapsulate"] > 0


def test_reveal_secret_in_local_mode(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-768")
    e = client.post(
        f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"], "reveal_secret": True}
    ).json()
    ss = base64.b64decode(e["shared_secret_b64"])
    assert len(ss) == 32 and engine.secret_fingerprint(ss) == e["secret_fingerprint"]
    d = client.post(
        f"{URL}/decapsulate",
        json={
            "private_key_pem": pair["private_key_pem"],
            "ciphertext_b64": e["ciphertext_b64"],
            "reveal_secret": True,
        },
    ).json()
    assert d["shared_secret_b64"] == e["shared_secret_b64"]


def test_reveal_secret_blocked_by_setting(client, db, api_kem_pair):
    pair = api_kem_pair("ML-KEM-768")
    before = get_app_settings(db)["reveal_secrets"]
    set_app_settings(db, {"reveal_secrets": False})
    try:
        e = client.post(
            f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"], "reveal_secret": True}
        ).json()
        assert e["shared_secret_b64"] is None
    finally:
        set_app_settings(db, {"reveal_secrets": before})


def test_reveal_secret_blocked_in_public_mode(client, api_kem_pair, monkeypatch):
    pair = api_kem_pair("ML-KEM-768")
    monkeypatch.setattr(get_settings(), "mode", "public")
    e = client.post(
        f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"], "reveal_secret": True}
    ).json()
    assert e["shared_secret_b64"] is None
    d = client.post(
        f"{URL}/decapsulate",
        json={
            "private_key_pem": pair["private_key_pem"],
            "ciphertext_b64": e["ciphertext_b64"],
            "reveal_secret": True,
        },
    ).json()
    assert d["shared_secret_b64"] is None


def test_modified_ciphertext_implicit_rejection(client, api_kem_pair):
    pair = api_kem_pair("ML-KEM-1024")
    e = client.post(f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"]}).json()
    ct = bytearray(base64.b64decode(e["ciphertext_b64"]))
    ct[7] ^= 0x80
    d = client.post(
        f"{URL}/decapsulate",
        json={
            "private_key_pem": pair["private_key_pem"],
            "ciphertext_b64": base64.b64encode(bytes(ct)).decode(),
        },
    )
    assert d.status_code == 200 and d.json()["secret_fingerprint"] != e["secret_fingerprint"]


@pytest.mark.parametrize("ct", ["AAAA", "not base64!!", base64.b64encode(b"\x00" * 1089).decode()])
def test_decapsulate_bad_ciphertext(ct, client, api_kem_pair):
    r = client.post(
        f"{URL}/decapsulate",
        json={"private_key_pem": api_kem_pair("ML-KEM-768")["private_key_pem"], "ciphertext_b64": ct},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_ciphertext"


def test_bad_keys(client, api_kem_pair, api_sig_pair):
    kem, sig = api_kem_pair("ML-KEM-768"), api_sig_pair("ML-DSA-65")
    cases = [
        ("encapsulate", {"public_key_pem": kem["private_key_pem"]}),  # private where public expected
        ("encapsulate", {"public_key_pem": sig["public_key_pem"]}),  # signature key
        ("encapsulate", {"public_key_pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"}),
        ("encapsulate", {"public_key_pem": "hello"}),
        ("decapsulate", {"private_key_pem": sig["private_key_pem"], "ciphertext_b64": "AAAA"}),
        (
            "decapsulate",
            {
                "private_key_pem": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n"  # gitleaks:allow (fake)
                "-----END ENCRYPTED PRIVATE KEY-----",
                "ciphertext_b64": "AAAA",
            },
        ),
    ]
    for op, body in cases:
        r = client.post(f"{URL}/{op}", json=body)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_key", (op, r.text)
        assert "PRIVATE KEY-----\n" not in r.json()["error"]["message"]


def test_validation_errors(client):
    r = client.post(f"{URL}/encapsulate", json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.post(f"{URL}/encapsulate", json={"public_key_pem": "x" * 70000})
    assert r.status_code == 422


def test_activity_log_has_no_secrets(client, db, api_kem_pair):
    pair = api_kem_pair("ML-KEM-512")
    client.post(f"{URL}/encapsulate", json={"public_key_pem": pair["public_key_pem"], "reveal_secret": True})
    rows = db.scalars(select(ActivityEvent).where(ActivityEvent.kind == "crypto")).all()
    summaries = [r.summary for r in rows]
    assert "ML-KEM-512 keygen" in summaries and "ML-KEM-512 encapsulate" in summaries
    assert not any("-----" in s or len(s) > 80 for s in summaries)
