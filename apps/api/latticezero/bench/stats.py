"""Descriptive statistics for benchmark samples (pure Python, no dependencies).

Definitions
-----------
* ``stdev``  — *sample* standard deviation (n - 1 denominator); 0.0 when n < 2.
* ``median`` — middle value (mean of the two middle values for even n).
* ``p95``    — 95th percentile by **linear interpolation between closest ranks** (the "type 7"
  definition used by NumPy's default and Excel's PERCENTILE.INC): position = 0.95 * (n - 1) over the
  sorted samples. For n = 1 it equals the single sample.
"""

from __future__ import annotations

import math
from collections.abc import Sequence


def percentile(sorted_values: Sequence[float], q: float) -> float:
    """Linear-interpolation percentile of an already sorted, non-empty sequence (0 <= q <= 100)."""
    if not sorted_values:
        raise ValueError("percentile of empty sequence")
    if not 0 <= q <= 100:
        raise ValueError("q must be within 0..100")
    pos = (len(sorted_values) - 1) * q / 100.0
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    frac = pos - lo
    return float(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac)


def summarize(samples: Sequence[float]) -> dict[str, float]:
    """Return ``{n, min, max, mean, median, stdev, p95}`` for ``samples`` (must be non-empty)."""
    if not samples:
        raise ValueError("cannot summarise zero samples")
    values = sorted(float(v) for v in samples)
    n = len(values)
    mean = math.fsum(values) / n
    stdev = math.sqrt(math.fsum((v - mean) ** 2 for v in values) / (n - 1)) if n > 1 else 0.0
    return {
        "n": n,
        "min": values[0],
        "max": values[-1],
        "mean": mean,
        "median": percentile(values, 50),
        "stdev": stdev,
        "p95": percentile(values, 95),
    }
