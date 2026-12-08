"""Locate and load a native OpenSSL >= 3.5 (libcrypto + libssl) through ctypes.

LatticeZero uses the system / bundled OpenSSL 3.5+ for primitives that the pyca/cryptography
bindings do not expose (ML-KEM-512, SLH-DSA) and for TLS 1.3 probing with hybrid groups.
No cryptographic primitive is implemented here — this module only binds to OpenSSL's public C API.
"""

from __future__ import annotations

import ctypes as C
import ctypes.util
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from ..config import get_settings

MIN_VERSION = 0x30500000  # OpenSSL 3.5.0

_WINDOWS_DIRS = [
    r"C:\Program Files\Git\ucrt64\bin",
    r"C:\Program Files\Git\mingw64\bin",
    r"C:\msys64\ucrt64\bin",
    r"C:\msys64\mingw64\bin",
    r"C:\Program Files\OpenSSL-Win64\bin",
    r"C:\Program Files\OpenSSL\bin",
]
_WINDOWS_NAMES = [("libcrypto-3-x64.dll", "libssl-3-x64.dll"), ("libcrypto-3.dll", "libssl-3.dll")]
_POSIX_NAMES = [("libcrypto.so.3", "libssl.so.3"), ("libcrypto.3.dylib", "libssl.3.dylib")]
_MAC_DIRS = ["/opt/homebrew/opt/openssl@3/lib", "/usr/local/opt/openssl@3/lib"]


@dataclass
class NativeOpenSSL:
    available: bool
    crypto: C.CDLL | None = None
    ssl: C.CDLL | None = None
    version_num: int = 0
    version_text: str = ""
    libcrypto_path: str | None = None
    libssl_path: str | None = None
    openssl_bin: str | None = None
    error: str | None = None
    _dll_dir_handles: list = field(default_factory=list, repr=False)

    def require(self) -> NativeOpenSSL:
        if not self.available:
            raise NativeUnavailable(self.error or "Native OpenSSL >= 3.5 is not available")
        return self


class NativeUnavailable(RuntimeError):
    """Raised when an operation needs native OpenSSL >= 3.5 but it could not be loaded."""


class OpenSSLError(RuntimeError):
    """A native OpenSSL call failed. Messages never include key or plaintext material."""


def _candidate_pairs() -> list[tuple[str, str]]:
    s = get_settings()
    pairs: list[tuple[str, str]] = []
    if s.openssl_libcrypto and s.openssl_libssl:
        pairs.append((s.openssl_libcrypto, s.openssl_libssl))
    if sys.platform == "win32":
        dirs = list(_WINDOWS_DIRS)
        exe = shutil.which("openssl")
        if exe:
            dirs.insert(0, str(Path(exe).parent))
        for d in dirs:
            for c, sl in _WINDOWS_NAMES:
                pc, ps = Path(d) / c, Path(d) / sl
                if pc.exists() and ps.exists():
                    pairs.append((str(pc), str(ps)))
    else:
        for c, sl in _POSIX_NAMES:
            pairs.append((c, sl))
        for d in _MAC_DIRS:
            pairs.append((f"{d}/libcrypto.3.dylib", f"{d}/libssl.3.dylib"))
        fc, fs = ctypes.util.find_library("crypto"), ctypes.util.find_library("ssl")
        if fc and fs:
            pairs.append((fc, fs))
    return pairs


def _find_openssl_bin(lib_dir: str | None) -> str | None:
    s = get_settings()
    candidates: list[str] = []
    if s.openssl_bin:
        candidates.append(s.openssl_bin)
    if lib_dir:
        candidates.append(str(Path(lib_dir) / ("openssl.exe" if sys.platform == "win32" else "openssl")))
    which = shutil.which("openssl")
    if which:
        candidates.append(which)
    for cand in candidates:
        if not Path(cand).exists():
            continue
        try:
            out = subprocess.run(
                [cand, "version"], capture_output=True, text=True, timeout=5, check=False
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            continue
        parts = out.split()
        if len(parts) >= 2 and parts[0] == "OpenSSL":
            major, minor, *_ = [*parts[1].split("."), "0", "0"][:3]
            if major.isdigit() and minor.isdigit() and (int(major), int(minor)) >= (3, 5):
                return cand
    return None


def _load() -> NativeOpenSSL:
    errors: list[str] = []
    for crypto_path, ssl_path in _candidate_pairs():
        handles = []
        try:
            if sys.platform == "win32" and os.path.isabs(crypto_path):
                handles.append(os.add_dll_directory(str(Path(crypto_path).parent)))
            lc = C.CDLL(crypto_path)
            ls = C.CDLL(ssl_path)
        except OSError as exc:
            errors.append(f"{crypto_path}: {exc}")
            for h in handles:
                h.close()
            continue
        lc.OpenSSL_version_num.restype = C.c_ulong
        lc.OpenSSL_version_num.argtypes = []
        lc.OpenSSL_version.restype = C.c_char_p
        lc.OpenSSL_version.argtypes = [C.c_int]
        num = int(lc.OpenSSL_version_num())
        text = (lc.OpenSSL_version(0) or b"").decode()
        if num < MIN_VERSION:
            errors.append(f"{crypto_path}: {text} is older than 3.5")
            continue
        lib_dir = str(Path(crypto_path).parent) if os.path.isabs(crypto_path) else None
        return NativeOpenSSL(
            available=True,
            crypto=lc,
            ssl=ls,
            version_num=num,
            version_text=text,
            libcrypto_path=crypto_path,
            libssl_path=ssl_path,
            openssl_bin=_find_openssl_bin(lib_dir),
            _dll_dir_handles=handles,
        )
    return NativeOpenSSL(
        available=False,
        error="Native OpenSSL >= 3.5 not found. Set LZ_OPENSSL_LIBCRYPTO and LZ_OPENSSL_LIBSSL. "
        + ("; ".join(errors[-3:]) if errors else ""),
    )


_lock = threading.Lock()
_native: NativeOpenSSL | None = None


def native() -> NativeOpenSSL:
    """Return the process-wide native OpenSSL handle (loaded once)."""
    global _native
    if _native is None:
        with _lock:
            if _native is None:
                _native = _load()
    return _native


def bind(lib: C.CDLL, name: str, restype, argtypes: list) -> C._CFuncPtr:
    fn = getattr(lib, name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


def last_error(lc: C.CDLL) -> str:
    """Drain the OpenSSL error queue into a short, non-sensitive message."""
    get = bind(lc, "ERR_get_error", C.c_ulong, [])
    to_str = bind(lc, "ERR_error_string_n", None, [C.c_ulong, C.c_char_p, C.c_size_t])
    msgs = []
    while True:
        code = get()
        if not code:
            break
        buf = C.create_string_buffer(256)
        to_str(code, buf, 256)
        msgs.append(buf.value.decode(errors="replace"))
    return "; ".join(msgs[-2:]) or "unknown OpenSSL error"
