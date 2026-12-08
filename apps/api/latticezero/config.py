"""Runtime configuration (environment variables prefixed ``LZ_``)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

API_ROOT = Path(__file__).resolve().parent.parent  # apps/api
REPO_ROOT = API_ROOT.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LZ_", env_file=".env", extra="ignore")

    mode: Literal["local", "public"] = "local"
    database_url: str = f"sqlite:///{(REPO_ROOT / 'var' / 'latticezero.db').as_posix()}"
    var_dir: Path = REPO_ROOT / "var"
    # Peers allowed to supply X-Forwarded-For (the Next.js server). Compose adds its bridge network.
    trusted_proxy_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.1/32", "::1/128"])
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"])
    # Host names this deployment answers to (Host and the proxy's X-Forwarded-Host), without ports.
    # Blocks DNS rebinding. "api" is the Compose service name; add the public name when deploying.
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "::1", "api"])

    # Native OpenSSL (>= 3.5). Explicit paths override auto-detection.
    openssl_libcrypto: str | None = None
    openssl_libssl: str | None = None
    openssl_bin: str | None = None

    # Limits
    max_message_bytes: int = 64 * 1024
    max_file_bytes: int = 25 * 1024 * 1024
    max_request_bytes: int = 26 * 1024 * 1024 + 64 * 1024
    max_bench_iterations: int = 500
    bench_time_budget_s: float = 60.0
    rate_limit_per_minute: int = 120  # general API, per client IP
    scan_rate_per_minute: int = 6  # scan submissions, per client IP
    scan_concurrency: int = 2
    bench_concurrency: int = 1
    job_queue_max: int = 20
    scan_timeout_s: float = 60.0
    tls_connect_timeout_s: float = 6.0
    tls_io_timeout_s: float = 8.0
    scanner_allowed_ports: list[int] = Field(default_factory=lambda: [443])

    # TLS lab endpoints (host:port). Docker overrides host to the tls-lab service name.
    tls_lab_host: str = "127.0.0.1"
    tls_lab_sni: str = "lab.latticezero.test"
    tls_lab_ports: dict[str, int] = Field(
        default_factory=lambda: {"classical": 8441, "hybrid": 8442, "pq-auth": 8443}
    )
    tls_lab_ca_file: Path | None = None  # defaults to var/tls-lab/ca.crt

    # Data retention default (days); user-adjustable in settings table
    retention_days: int = 30

    @property
    def is_public(self) -> bool:
        return self.mode == "public"

    @property
    def lab_ca_path(self) -> Path:
        return self.tls_lab_ca_file or (self.var_dir / "tls-lab" / "ca.crt")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if s.is_public:
        # Tighter defaults for shared/public demonstrations.
        s.max_file_bytes = min(s.max_file_bytes, 10 * 1024 * 1024)
        s.max_request_bytes = min(s.max_request_bytes, 11 * 1024 * 1024)
        s.max_bench_iterations = min(s.max_bench_iterations, 200)
    s.var_dir.mkdir(parents=True, exist_ok=True)
    return s
