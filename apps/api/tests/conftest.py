"""Shared fixtures. Each test session uses an isolated temporary SQLite database."""

import os
import tempfile
import warnings
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="lz-test-"))
os.environ.setdefault("LZ_DATABASE_URL", f"sqlite:///{(_tmp / 'test.db').as_posix()}")
os.environ.setdefault("LZ_VAR_DIR", str(_tmp / "var"))
os.environ.setdefault("LZ_RATE_LIMIT_PER_MINUTE", "100000")
os.environ.setdefault("LZ_SCAN_RATE_PER_MINUTE", "100000")
os.environ.setdefault("LZ_ALLOWED_HOSTS", '["testserver", "localhost", "127.0.0.1", "::1"]')
warnings.filterwarnings("ignore", message=".*httpx2.*")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from latticezero.db import SessionLocal  # noqa: E402
from latticezero.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """Per-endpoint limits (e.g. 30 reports a minute) are real; start each test with empty windows."""
    from latticezero.security import limiter

    limiter.clear()
