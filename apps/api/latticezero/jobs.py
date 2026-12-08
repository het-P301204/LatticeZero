"""Bounded background job runner with cooperative cancellation and deadlines.

Scans and benchmarks run on small thread pools. The queue is bounded; a full queue is reported as
HTTP 503 ``queue_full``. Native calls are not interruptible, so each job step must itself be bounded
(socket timeouts, iteration caps); jobs call ``ctx.check()`` between steps.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from .errors import ApiError

log = logging.getLogger("latticezero.jobs")


class JobCancelled(Exception):
    pass


class JobTimeout(Exception):
    pass


class JobContext:
    def __init__(self, job_id: str, deadline: float) -> None:
        self.job_id = job_id
        self.deadline = deadline
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def check(self) -> None:
        if self._cancel.is_set():
            raise JobCancelled(self.job_id)
        if time.monotonic() > self.deadline:
            raise JobTimeout(self.job_id)


class JobRunner:
    def __init__(self, name: str, workers: int, max_queue: int) -> None:
        self.name = name
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"lz-{name}")
        self._slots = threading.BoundedSemaphore(max_queue)
        self._jobs: dict[str, JobContext] = {}
        self._lock = threading.Lock()

    def submit(self, job_id: str, fn: Callable[[JobContext], None], timeout_s: float) -> JobContext:
        if not self._slots.acquire(blocking=False):
            raise ApiError(503, "queue_full", f"The {self.name} queue is full. Try again shortly.")
        ctx = JobContext(job_id, time.monotonic() + timeout_s)
        with self._lock:
            self._jobs[job_id] = ctx

        def run() -> None:
            try:
                # Deadline counts from start of execution, not submission.
                ctx.deadline = time.monotonic() + timeout_s
                fn(ctx)
            except Exception:
                log.exception("job %s failed", job_id)
            finally:
                with self._lock:
                    self._jobs.pop(job_id, None)
                self._slots.release()

        self._pool.submit(run)
        return ctx

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            ctx = self._jobs.get(job_id)
        if ctx:
            ctx.cancel()
            return True
        return False

    def active(self, job_id: str) -> bool:
        with self._lock:
            return job_id in self._jobs

    def shutdown(self) -> None:
        with self._lock:
            for ctx in self._jobs.values():
                ctx.cancel()
        self._pool.shutdown(wait=False, cancel_futures=True)


_runners: dict[str, JobRunner] = {}
_rlock = threading.Lock()


def runner(name: str) -> JobRunner:
    """Process-wide runner: ``runner("scans")`` / ``runner("benchmarks")``."""
    from .config import get_settings

    with _rlock:
        if name not in _runners:
            s = get_settings()
            workers = s.scan_concurrency if name == "scans" else s.bench_concurrency
            _runners[name] = JobRunner(name, workers, s.job_queue_max)
        return _runners[name]


def shutdown_all() -> None:
    with _rlock:
        for r in _runners.values():
            r.shutdown()
        _runners.clear()
