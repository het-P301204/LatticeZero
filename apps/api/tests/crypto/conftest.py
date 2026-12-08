"""Shared fixtures for crypto tests: cached key pairs (keygen is slow for RSA / SLH-DSA) and vectors."""

import json
from pathlib import Path

import pytest

from latticezero.crypto import engine

VECTORS = Path(__file__).parent / "vectors"


def load_vectors(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


class _KeyCache:
    def __init__(self, generate) -> None:
        self._generate, self._keys = generate, {}

    def __call__(self, algorithm: str, slot: int = 0):
        if (algorithm, slot) not in self._keys:
            self._keys[(algorithm, slot)] = self._generate(algorithm)
        return self._keys[(algorithm, slot)]


@pytest.fixture(scope="session")
def kem_key():
    """``kem_key(alg, slot=0)`` -> engine private key (distinct slots give distinct keys)."""
    return _KeyCache(engine.kem_generate)


@pytest.fixture(scope="session")
def sig_key():
    return _KeyCache(engine.sig_generate)


@pytest.fixture(scope="session")
def api_kem_pair(client):
    """``api_kem_pair(alg)`` -> /kem/keygen response (cached per algorithm)."""
    cache: dict[str, dict] = {}

    def get(algorithm: str) -> dict:
        if algorithm not in cache:
            r = client.post("/api/v1/kem/keygen", json={"algorithm": algorithm})
            assert r.status_code == 200, r.text
            cache[algorithm] = r.json()
        return cache[algorithm]

    return get


@pytest.fixture(scope="session")
def api_sig_pair(client):
    cache: dict[str, dict] = {}

    def get(algorithm: str) -> dict:
        if algorithm not in cache:
            r = client.post("/api/v1/signatures/keygen", json={"algorithm": algorithm})
            assert r.status_code == 200, r.text
            cache[algorithm] = r.json()
        return cache[algorithm]

    return get
