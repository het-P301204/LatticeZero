"""Benchmark runner: executes *real* cryptographic operations and records wall-clock timings.

Method
------
* Each (algorithm, operation) pair is a ``Task``. Per-iteration set-up (e.g. a fresh AEAD nonce) runs
  **outside** the timed region; only the measured operation sits between two ``time.perf_counter_ns()``
  reads. Warm-up iterations run first and are discarded.
* Results of the measured call are verified *after* the timer stops (e.g. a verify must return True).
* Budgeting: the whole run has ``settings.bench_time_budget_s`` seconds. Every task gets a time cap of
  ``remaining budget / remaining tasks`` (minimum 0.25 s) and stops early, keeping the samples taken so
  far, when it is reached. Slow parameter sets (SLH-DSA ``s`` signing, RSA key generation ...) carry
  fixed iteration caps. Every limit that applied is recorded in ``notes``.
* Numbers are never generated, interpolated or extrapolated; sizes are taken from produced bytes.
"""

from __future__ import annotations

import base64
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..crypto import engine
from ..db import session_scope
from ..jobs import JobCancelled, JobContext, JobTimeout
from ..models import BenchmarkMeasurement, BenchmarkRun
from .env import environment
from .stats import summarize

MIN_PAYLOAD = 16
MAX_PAYLOAD = 16 * 1024 * 1024
MAX_SAMPLES_STORED = 500
MIN_TASK_CAP_S = 0.25

KEY_AGREEMENT_ALGORITHMS = ["X25519", "ECDH-P256"]
SYMMETRIC_ALGORITHMS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"]
TLS_PROFILES = ["classical", "hybrid"]
TLS_ENDPOINT = "hybrid"

CATEGORIES: dict[str, list[str]] = {
    "kem": list(engine.KEM_ALGORITHMS),
    "key_agreement": KEY_AGREEMENT_ALGORITHMS,
    "signature": list(engine.SIGNATURE_ALGORITHMS),
    "symmetric": SYMMETRIC_ALGORITHMS,
    "tls": TLS_PROFILES,
}
OPERATIONS: dict[str, tuple[str, ...]] = {
    "kem": ("keygen", "encapsulate", "decapsulate"),
    "key_agreement": ("keygen", "derive"),
    "signature": ("keygen", "sign", "verify"),
    "symmetric": ("encrypt", "decrypt"),
    "tls": ("handshake",),
}

MEMORY_NOTE = "Memory usage of native code is not reliably measurable from Python and is not reported."
PRIVATE_KEY_NOTE = (
    "Measured private key size is the PKCS#8 DER export of the provider in use. Providers differ "
    "(some export a 32/64-byte seed, others the expanded FIPS key), so it can differ from the "
    "expanded private key size in the reference column."
)
SYMMETRIC_NOTE = (
    "Encrypt uses a fresh random 96-bit nonce per operation (generated outside the timed region). "
    "Decrypt authenticates and decrypts one fixed ciphertext. Throughput is payload size divided by "
    "the mean operation time."
)
ECDSA_NOTE = (
    "ECDSA signatures are DER-encoded and vary by a few bytes; the size shown is from one produced signature."
)


class BenchmarkError(Exception):
    """A benchmark step failed its own correctness check (never carries secret material)."""


# ----------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------


@dataclass
class BenchConfig:
    category: str
    algorithms: list[str]
    iterations: int
    warmup: int
    payload_bytes: int | None = None
    time_budget_s: float = 60.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "iterations": self.iterations,
            "warmup": self.warmup,
            "payload_bytes": self.payload_bytes,
            "time_budget_s": self.time_budget_s,
        }


def normalise_config(
    category: str, algorithms: list[str], iterations: int, warmup: int, payload_bytes: int | None
) -> tuple[BenchConfig, dict[str, Any]]:
    """Clamp requested parameters to server limits. Returns the config and the *requested* values."""
    s = get_settings()
    requested = {"iterations": iterations, "warmup": warmup, "payload_bytes": payload_bytes}
    notes: list[str] = []
    its = max(1, min(int(iterations), s.max_bench_iterations))
    if its != iterations:
        notes.append(
            f"Iterations clamped from {iterations} to {its} (server limit {s.max_bench_iterations})."
        )
    wu = max(0, min(int(warmup), 50))
    if wu != warmup:
        notes.append(f"Warm-up clamped from {warmup} to {wu}.")
    payload: int | None = None
    if category in ("signature", "symmetric"):
        default = 1024 * 1024 if category == "symmetric" else 1024
        want = default if payload_bytes is None else int(payload_bytes)
        payload = max(MIN_PAYLOAD, min(want, MAX_PAYLOAD))
        if payload != want:
            notes.append(
                f"Payload clamped from {want} to {payload} bytes (allowed {MIN_PAYLOAD}..{MAX_PAYLOAD})."
            )
    unique = list(dict.fromkeys(algorithms))
    cfg = BenchConfig(category, unique, its, wu, payload, float(s.bench_time_budget_s), notes)
    return cfg, requested


# ----------------------------------------------------------------------------------------------
# Tasks
# ----------------------------------------------------------------------------------------------


@dataclass
class MeasurementResult:
    algorithm: str
    provider: str
    operation: str
    stats: dict[str, float]
    samples: list[float]
    throughput_mib_s: float | None
    unit: str = "ms"


@dataclass
class BenchOutput:
    measurements: list[MeasurementResult] = field(default_factory=list)
    sizes: list[dict[str, Any]] = field(default_factory=list)
    reference_sizes: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tls_summary: list[dict[str, Any]] = field(default_factory=list)

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def result_json(self) -> dict[str, Any]:
        return {
            "sizes": self.sizes,
            "reference_sizes": self.reference_sizes,
            "notes": self.notes,
            "tls_summary": self.tls_summary,
        }


@dataclass
class Task:
    algorithm: str
    provider: str
    operation: str
    op: Callable[[Any], Any]
    pre: Callable[[], Any] | None = None
    check: Callable[[Any], bool] | None = None
    iter_cap: int | None = None
    bytes_per_op: int | None = None
    value_of: Callable[[Any, float], float | None] | None = None  # override the sample (ms) from the result
    observe: Callable[[Any], None] | None = None
    finish: Callable[[BenchOutput], None] | None = None


def _slow_cap(algorithm: str, operation: str) -> int | None:
    if algorithm.startswith("SLH-DSA"):
        small = algorithm.endswith("s")
        if operation == "sign":
            return 5 if small else 25
        if operation == "keygen" and small:
            return 20
    if algorithm == "RSA-PSS-3072" and operation == "keygen":
        return 10
    return None


def _der_len(pem: bytes) -> int:
    body = b"".join(line for line in pem.strip().splitlines() if not line.startswith(b"-----"))
    return len(base64.b64decode(body))


def _size_row(algorithm: str, **kw: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "algorithm": algorithm,
        "public_key": None,
        "private_key": None,
        "ciphertext": None,
        "signature": None,
        "shared_secret": None,
    }
    row.update(kw)
    row["source"] = "measured"
    return row


def _kem_tasks(alg: str, cfg: BenchConfig, out: BenchOutput) -> list[Task]:
    prov = engine.provider_for(alg)
    priv = engine.kem_generate(alg)
    pub = priv.public_key()
    ct, ss = pub.encapsulate()
    if priv.decapsulate(ct) != ss:
        raise BenchmarkError(f"{alg}: decapsulation did not reproduce the shared secret")
    out.sizes.append(
        _size_row(
            alg,
            public_key=len(pub.raw()),
            private_key=_der_len(priv.pem()),
            ciphertext=len(ct),
            shared_secret=len(ss),
            public_key_encoding="raw (FIPS 203 encoding)",
            private_key_encoding=f"PKCS#8 DER ({prov})",
        )
    )
    out.note(PRIVATE_KEY_NOTE)
    return [
        Task(alg, prov, "keygen", lambda _: engine.kem_generate(alg), iter_cap=_slow_cap(alg, "keygen")),
        Task(alg, prov, "encapsulate", lambda _: pub.encapsulate()),
        Task(alg, prov, "decapsulate", lambda _: priv.decapsulate(ct), check=lambda r: r == ss),
    ]


def _signature_tasks(alg: str, cfg: BenchConfig, out: BenchOutput) -> list[Task]:
    prov = engine.provider_for(alg)
    priv = engine.sig_generate(alg)
    pub = priv.public_key()
    msg = engine.random_bytes(cfg.payload_bytes or 1024)
    sig = priv.sign(msg)
    if not pub.verify(msg, sig):
        raise BenchmarkError(f"{alg}: a freshly produced signature did not verify")
    pk_enc = {
        "RSA-PSS-3072": "PKCS#1 DER RSAPublicKey",
        "ECDSA-P256": "SEC1 uncompressed point",
        "Ed25519": "raw (RFC 8032)",
    }.get(alg, "raw (FIPS encoding)")
    out.sizes.append(
        _size_row(
            alg,
            public_key=len(pub.raw()),
            private_key=_der_len(priv.pem()),
            signature=len(sig),
            public_key_encoding=pk_enc,
            private_key_encoding=f"PKCS#8 DER ({prov})",
        )
    )
    out.note(PRIVATE_KEY_NOTE)
    if alg == "ECDSA-P256":
        out.note(ECDSA_NOTE)
    return [
        Task(alg, prov, "keygen", lambda _: engine.sig_generate(alg), iter_cap=_slow_cap(alg, "keygen")),
        Task(alg, prov, "sign", lambda _: priv.sign(msg), iter_cap=_slow_cap(alg, "sign")),
        Task(alg, prov, "verify", lambda _: pub.verify(msg, sig), check=lambda r: r is True),
    ]


def _key_agreement_tasks(alg: str, cfg: BenchConfig, out: BenchOutput) -> list[Task]:
    from cryptography.hazmat.primitives import serialization

    priv = engine.key_agreement_generate(alg)
    peer_pub = engine.key_agreement_generate(alg).public_key()
    secret = engine.key_agreement_derive(alg, priv, peer_pub)
    pk = engine.key_agreement_public_raw(alg, priv)
    sk = priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    out.sizes.append(
        _size_row(
            alg,
            public_key=len(pk),
            private_key=len(sk),
            shared_secret=len(secret),
            public_key_encoding="raw (RFC 7748)" if alg == "X25519" else "SEC1 uncompressed point",
            private_key_encoding="PKCS#8 DER (pyca)",
        )
    )
    return [
        Task(alg, "pyca", "keygen", lambda _: engine.key_agreement_generate(alg)),
        Task(
            alg,
            "pyca",
            "derive",
            lambda _: engine.key_agreement_derive(alg, priv, peer_pub),
            check=lambda r: r == secret,
        ),
    ]


def _symmetric_tasks(alg: str, cfg: BenchConfig, out: BenchOutput) -> list[Task]:
    n = cfg.payload_bytes or 1024 * 1024
    key = engine.random_bytes(16 if alg == "AES-128-GCM" else 32)
    data = engine.random_bytes(n)
    nonce0 = engine.random_bytes(engine.GCM_NONCE_BYTES)
    ct0 = engine.aead_encrypt(alg, key, nonce0, data, None)
    out.note(SYMMETRIC_NOTE)
    return [
        Task(
            alg,
            "pyca",
            "encrypt",
            lambda nonce: engine.aead_encrypt(alg, key, nonce, data, None),
            pre=lambda: engine.random_bytes(engine.GCM_NONCE_BYTES),
            bytes_per_op=n,
        ),
        Task(
            alg,
            "pyca",
            "decrypt",
            lambda _: engine.aead_decrypt(alg, key, nonce0, ct0, None),
            check=lambda r: r == data,
            bytes_per_op=n,
        ),
    ]


def _tls_tasks(profile: str, out: BenchOutput, handshake: Callable | None) -> list[Task]:
    if handshake is None:
        from ..scanner.lab import handshake as lab_handshake

        handshake = lab_handshake
    observations: list[dict] = []

    def op(_: Any) -> dict:
        try:
            return handshake(TLS_ENDPOINT, profile)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error_code": type(exc).__name__}

    def value_of(result: dict, _elapsed_ms: float) -> float | None:
        ms = result.get("handshake_ms")
        return float(ms) if result.get("ok") and isinstance(ms, (int, float)) else None

    def finish(o: BenchOutput) -> None:
        good = [r for r in observations if r.get("ok")]
        bad = len(observations) - len(good)
        entry: dict[str, Any] = {
            "algorithm": profile,
            "endpoint": TLS_ENDPOINT,
            "ok_handshakes": len(good),
            "failed_handshakes": bad,
            "group": None,
            "bytes_sent": None,
            "bytes_received": None,
        }
        if good:
            entry["group"] = good[-1].get("group")
            for k in ("bytes_sent", "bytes_received"):
                vals = sorted(r[k] for r in good if isinstance(r.get(k), int))
                entry[k] = vals[len(vals) // 2] if vals else None
            if bad:
                o.note(
                    f"TLS profile '{profile}': {bad} handshake(s) failed; excluded from the statistics."
                )
        elif observations:
            codes = {str(r.get("error_code") or "error") for r in observations}
            o.note(f"TLS profile '{profile}': no successful handshake ({', '.join(sorted(codes))}).")
        o.tls_summary.append(entry)

    return [
        Task(
            profile,
            "openssl-evp",
            "handshake",
            op,
            value_of=value_of,
            observe=observations.append,
            finish=finish,
        )
    ]


def _tasks_for(cfg: BenchConfig, alg: str, out: BenchOutput, handshake: Callable | None) -> list[Task]:
    if cfg.category == "kem":
        return _kem_tasks(alg, cfg, out)
    if cfg.category == "signature":
        return _signature_tasks(alg, cfg, out)
    if cfg.category == "key_agreement":
        return _key_agreement_tasks(alg, cfg, out)
    if cfg.category == "symmetric":
        return _symmetric_tasks(alg, cfg, out)
    if cfg.category == "tls":
        return _tls_tasks(alg, out, handshake)
    raise BenchmarkError(f"Unknown category: {cfg.category}")


# ----------------------------------------------------------------------------------------------
# Execution
# ----------------------------------------------------------------------------------------------


def _run_task(
    task: Task,
    cfg: BenchConfig,
    ctx: JobContext,
    cap_s: float,
    out: BenchOutput,
    progress: Callable[[float], None],
) -> None:
    started = time.monotonic()
    warm = cfg.warmup if task.iter_cap is None else min(cfg.warmup, 1)
    for _ in range(warm):
        ctx.check()
        if time.monotonic() - started > cap_s / 2:
            break
        arg = task.pre() if task.pre else None
        task.op(arg)

    iters = cfg.iterations if task.iter_cap is None else min(cfg.iterations, task.iter_cap)
    label = f"{task.algorithm} {task.operation}"
    if iters < cfg.iterations:
        out.note(f"{label}: limited to {iters} iterations (slow operation; {cfg.iterations} requested).")
    samples: list[float] = []
    loop_start = time.monotonic()
    failures = 0
    for i in range(iters):
        ctx.check()
        arg = task.pre() if task.pre else None
        t0 = time.perf_counter_ns()
        res = task.op(arg)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
        if task.observe:
            task.observe(res)
        if task.check is not None and not task.check(res):
            raise BenchmarkError(f"{label}: result failed its correctness check")
        value = task.value_of(res, elapsed_ms) if task.value_of else elapsed_ms
        if value is None:
            failures += 1
            if not samples or failures >= 3:
                break
        else:
            samples.append(round(value, 6))
        progress((i + 1) / iters)
        if time.monotonic() - loop_start > cap_s and i + 1 < iters:
            out.note(f"{label}: stopped after {len(samples)} of {iters} iterations (time cap {cap_s:.1f} s).")
            break
    if samples:
        stats = summarize(samples)
        thr = None
        if task.bytes_per_op and stats["mean"] > 0:
            thr = (task.bytes_per_op / (1024 * 1024)) / (stats["mean"] / 1000.0)
        out.measurements.append(
            MeasurementResult(
                task.algorithm, task.provider, task.operation, stats, samples[:MAX_SAMPLES_STORED], thr
            )
        )
    if task.finish:
        task.finish(out)


def execute(
    cfg: BenchConfig,
    ctx: JobContext,
    out: BenchOutput,
    *,
    on_progress: Callable[[float], None] | None = None,
    on_measurement: Callable[[MeasurementResult], None] | None = None,
    handshake: Callable | None = None,
) -> None:
    """Run every task of ``cfg``; results accumulate in ``out`` (also when cancelled part-way)."""
    out.notes.extend(n for n in cfg.notes if n not in out.notes)
    out.note(MEMORY_NOTE)
    for alg in cfg.algorithms:
        spec = engine.SPECS.get(alg)
        if spec is not None and spec.public_key is not None:
            out.reference_sizes.append(
                {
                    "algorithm": alg,
                    "public_key": spec.public_key,
                    "private_key": spec.private_key,
                    "ciphertext": spec.ciphertext,
                    "signature": spec.signature,
                    "source": spec.size_source,
                }
            )
    ops_per_alg = len(OPERATIONS[cfg.category])
    total = max(1, len(cfg.algorithms) * ops_per_alg)
    done = 0
    deadline = time.monotonic() + cfg.time_budget_s
    last_push = 0.0

    def push(frac_in_task: float, force: bool = False) -> None:
        nonlocal last_push
        now = time.monotonic()
        if on_progress and (force or now - last_push >= 0.25):
            last_push = now
            on_progress(min(0.999, (done + frac_in_task) / total))

    for alg in cfg.algorithms:
        ctx.check()
        if time.monotonic() >= deadline:
            out.note(f"{alg}: skipped, the {cfg.time_budget_s:.0f} s time budget was exhausted.")
            done += ops_per_alg
            continue
        tasks = _tasks_for(cfg, alg, out, handshake)
        for task in tasks:
            ctx.check()
            if time.monotonic() >= deadline:
                out.note(f"{alg} {task.operation}: skipped, the time budget was exhausted.")
                done += 1
                continue
            cap = max(MIN_TASK_CAP_S, (deadline - time.monotonic()) / max(1, total - done))
            before = len(out.measurements)
            _run_task(task, cfg, ctx, cap, out, push)
            done += 1
            push(0.0, force=True)
            if on_measurement and len(out.measurements) > before:
                on_measurement(out.measurements[-1])
    if on_progress:
        on_progress(1.0)


# ----------------------------------------------------------------------------------------------
# Persistence + job wrapper
# ----------------------------------------------------------------------------------------------


def create_run(db: Session, cfg: BenchConfig, requested: dict[str, Any]) -> BenchmarkRun:
    run = BenchmarkRun(
        category=cfg.category,
        algorithms=cfg.algorithms,
        config={
            **cfg.to_dict(),
            "requested": requested,
            "max_iterations": get_settings().max_bench_iterations,
        },
        status="queued",
        progress=0.0,
        environment={},
        result={"notes": list(cfg.notes)},
    )
    db.add(run)
    db.commit()
    return run


def job_timeout_s(cfg: BenchConfig) -> float:
    return cfg.time_budget_s * 1.5 + 30.0


def make_job(run_id: str, handshake: Callable | None = None) -> Callable[[JobContext], None]:
    def job(ctx: JobContext) -> None:
        with session_scope() as db:
            run = db.get(BenchmarkRun, run_id)
            if run is None or run.status in ("cancelled", "completed", "failed"):
                return
            cfg = BenchConfig(
                run.category,
                list(run.algorithms),
                int(run.config["iterations"]),
                int(run.config["warmup"]),
                run.config.get("payload_bytes"),
                float(run.config.get("time_budget_s", 60.0)),
                list(run.result.get("notes", [])),
            )
            run.status = "running"
            run.environment = environment()

        out = BenchOutput()

        def on_progress(p: float) -> None:
            with session_scope() as db:
                db.execute(update(BenchmarkRun).where(BenchmarkRun.id == run_id).values(progress=p))

        def on_measurement(m: MeasurementResult) -> None:
            with session_scope() as db:
                db.add(
                    BenchmarkMeasurement(
                        run_id=run_id,
                        algorithm=m.algorithm,
                        provider=m.provider,
                        operation=m.operation,
                        unit=m.unit,
                        stats=m.stats,
                        samples=m.samples,
                        throughput_mib_s=m.throughput_mib_s,
                    )
                )

        status, error = "completed", None
        try:
            execute(
                cfg, ctx, out, on_progress=on_progress, on_measurement=on_measurement, handshake=handshake
            )
            if not out.measurements:
                status, error = "failed", ("No measurements were produced. " + " ".join(out.notes[-2:]))[:300]
        except JobCancelled:
            status = "cancelled"
        except JobTimeout:
            status, error = "failed", "The benchmark exceeded its time limit."
        except Exception as exc:  # noqa: BLE001
            status, error = "failed", f"{type(exc).__name__}: {exc}"[:300]
        finally:
            with session_scope() as db:
                run = db.get(BenchmarkRun, run_id)
                if run is not None:
                    run.status = status
                    run.error = error
                    run.result = out.result_json()
                    run.finished_at = datetime.now(UTC)
                    if status == "completed":
                        run.progress = 1.0

    return job
