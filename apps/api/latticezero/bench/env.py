"""Runtime environment description recorded with every benchmark run (best-effort, cross-platform)."""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from functools import lru_cache

from ..crypto import engine


def _cpu_model() -> str:
    try:
        if sys.platform == "win32":
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            ) as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        if sys.platform.startswith("linux"):
            with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.lower().startswith(("model name", "hardware", "cpu model")):
                        return line.split(":", 1)[1].strip()
        if sys.platform == "darwin":
            out = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            ).stdout.strip()
            if out:
                return out
    except (OSError, ImportError, subprocess.SubprocessError, IndexError):
        pass
    return platform.processor() or "unknown"


@lru_cache(maxsize=1)
def _static_environment() -> dict:
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": _cpu_model(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
    }


def environment() -> dict:
    """``{platform, machine, cpu, cpu_count, python, providers}`` (providers are not cached)."""
    env = dict(_static_environment())
    env["providers"] = [
        {"id": p["id"], "name": p["name"], "version": p["version"], "available": p["available"]}
        for p in engine.providers_info()
    ]
    return env
