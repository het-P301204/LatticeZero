import json
import re

from latticezero.crypto.engine import SPECS
from latticezero.routers.algorithms import DATA_FILE

REQUIRED = [
    "id",
    "name",
    "family",
    "category",
    "standard",
    "summary",
    "purpose",
    "parameter_sets",
    "security_assumptions",
    "quantum_considerations",
    "use_cases",
    "implementation_notes",
    "migration_alternatives",
    "quantum_status",
]
STATUSES = {"quantum_resistant", "quantum_vulnerable", "reduced_margin"}
SIZE_KEYS = ("public_key", "private_key", "ciphertext", "signature", "shared_secret")
EXPECTED = {
    "ml-kem",
    "ml-dsa",
    "slh-dsa",
    "rsa",
    "ecdsa",
    "ed25519",
    "x25519",
    "aes",
    "sha-2",
    "sha-3",
    "chacha20-poly1305",
    "hkdf",
}


def load():
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def test_schema_and_coverage():
    data = load()
    assert {e["id"] for e in data} == EXPECTED and len({e["id"] for e in data}) == len(data)
    for e in data:
        for key in REQUIRED:
            assert e.get(key) not in (None, "", []), f"{e['id']} missing {key}"
        assert e["quantum_status"] in STATUSES
        assert e["standard"] and e["parameter_sets"]
        for s in e["standard"]:
            assert s["label"] and re.match(
                r"^https://(csrc\.nist\.gov|www\.rfc-editor\.org|datatracker\.ietf\.org)/", s["url"]
            )
        for p in e["parameter_sets"]:
            assert p["name"]
            for k in SIZE_KEYS:
                assert p.get(k) is None or (isinstance(p[k], int) and p[k] > 0)
            assert p.get("security_category") in (None, 1, 2, 3, 4, 5)


def test_pqc_parameter_sizes_match_engine_specs():
    checked = 0
    for e in load():
        for p in e["parameter_sets"]:
            spec = SPECS.get(p["name"])
            if spec is None or spec.family != "pqc":
                continue
            checked += 1
            assert p["security_category"] == spec.security_category, p["name"]
            for k in SIZE_KEYS:
                assert p.get(k) == getattr(spec, k), (p["name"], k)
    assert checked == 3 + 3 + 12  # ML-KEM, ML-DSA, SLH-DSA


def test_quantum_status_classification():
    status = {e["id"]: e["quantum_status"] for e in load()}
    assert all(status[i] == "quantum_resistant" for i in ("ml-kem", "ml-dsa", "slh-dsa"))
    assert all(status[i] == "quantum_vulnerable" for i in ("rsa", "ecdsa", "ed25519", "x25519"))
    assert all(status[i] == "reduced_margin" for i in ("aes", "sha-2", "sha-3", "chacha20-poly1305", "hkdf"))
