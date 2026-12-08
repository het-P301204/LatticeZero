#!/usr/bin/env python3
"""LatticeZero hybrid-TLS lab: generate a lab PKI with the ``openssl`` CLI, then supervise three
``openssl s_server -www`` endpoints (decision D5 in docs/ARCHITECTURE.md).

Endpoints (TLS 1.3 only):

=========  =============================================  ===================================
id         server groups                                  certificate
=========  =============================================  ===================================
classical  X25519                                         ECDSA P-256  (lab ECDSA CA)
hybrid     X25519MLKEM768, SecP256r1MLKEM768, X25519      ECDSA P-256  (lab ECDSA CA)
pq-auth    X25519MLKEM768 only (no classical fallback)    ML-DSA-65    (lab ML-DSA-65 CA)
=========  =============================================  ===================================

PKI choice: two runtime-generated roots — an ECDSA P-256 CA for the classical/hybrid leaves and an
ML-DSA-65 CA for the pq-auth leaf — so the pq-auth chain is post-quantum end to end (leaf key *and*
issuer signature). ``ca.crt`` is the concatenation of both roots and is the only file the API needs.
Keys and certificates are lab-only, written to ``--out`` (default ``var/tls-lab/``, never committed).

Standard library only; cross-platform; every subprocess uses an argument array (no shell).
Requires OpenSSL >= 3.5 (ML-KEM groups, ML-DSA keys). Stop with Ctrl+C / SIGTERM (children are
terminated), or with ``--stop-on-stdin-eof`` when supervised by another process.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

# services/tls-lab/lab.py -> repository root. Only the default --out uses it. In the container the
# script is /app/lab.py and LZ_TLS_LAB_OUT is always set; .parent (unlike .parents[2]) cannot fail
# on such a short path.
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_PORTS = {"classical": 8441, "hybrid": 8442, "pq-auth": 8443}
ENDPOINTS = {
    "classical": {"groups": "X25519", "cert": "ecdsa"},
    "hybrid": {"groups": "X25519MLKEM768:SecP256r1MLKEM768:X25519", "cert": "ecdsa"},
    "pq-auth": {"groups": "X25519MLKEM768", "cert": "mldsa65"},
}
LEAF_DAYS = 90
CA_DAYS = 825
RENEW_BEFORE_S = 7 * 86400
REQ_CNF = "[ req ]\ndistinguished_name = dn\nprompt = no\n[ dn ]\nCN = LatticeZero Lab\n"


def log(msg: str) -> None:
    print(f"[tls-lab] {msg}", file=sys.stderr, flush=True)


def find_openssl(explicit: str | None) -> str:
    candidates = [explicit, os.environ.get("LZ_OPENSSL_BIN"), shutil.which("openssl")]
    if sys.platform == "win32":
        candidates += [r"C:\Program Files\Git\ucrt64\bin\openssl.exe", r"C:\msys64\ucrt64\bin\openssl.exe"]
    for c in candidates:
        if not c or not Path(c).exists():
            continue
        out = subprocess.run([c, "version"], capture_output=True, text=True, timeout=10, check=False).stdout
        parts = out.split()
        if len(parts) >= 2 and parts[0] == "OpenSSL":
            major, minor = [*parts[1].split("."), "0"][:2]
            if major.isdigit() and minor.isdigit() and (int(major), int(minor)) >= (3, 5):
                return c
            log(f"ignoring {c}: {out.strip()} (need >= 3.5)")
    raise SystemExit("OpenSSL >= 3.5 CLI not found (set --openssl or LZ_OPENSSL_BIN)")


def run(openssl: str, *args: str) -> None:
    proc = subprocess.run([openssl, *args], capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"openssl {args[0]} failed: {proc.stderr.strip()[:500]}")


def _private(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o600)


def certs_current(openssl: str, out: Path, sni: str) -> bool:
    meta = out / "lab-pki.json"
    files = ["ca.crt", "ecdsa.crt", "ecdsa.key", "mldsa65.crt", "mldsa65.key"]
    if not meta.exists() or not all((out / f).exists() for f in files):
        return False
    try:
        if json.loads(meta.read_text()).get("sni") != sni:
            return False
    except (OSError, ValueError):
        return False
    for leaf in ("ecdsa.crt", "mldsa65.crt"):
        proc = subprocess.run(
            [openssl, "x509", "-in", str(out / leaf), "-noout", "-checkend", str(RENEW_BEFORE_S)],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return False
    return True


def generate_pki(openssl: str, out: Path, sni: str, ca_out: Path | None = None) -> None:
    """Issue the two lab roots and leaves. Files are created owner-only (umask 077) and the CA
    private keys are deleted once the leaves are signed: a restart that needs new certificates
    regenerates the whole PKI, so the roots never need to sign anything again."""
    old_umask = os.umask(0o077) if os.name == "posix" else None
    try:
        _generate_pki(openssl, out, sni, ca_out)
    finally:
        if old_umask is not None:
            os.umask(old_umask)


def _generate_pki(openssl: str, out: Path, sni: str, ca_out: Path | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    cnf = out / "req.cnf"
    cnf.write_text(REQ_CNF)
    ca_ext = [
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]
    san = f"subjectAltName=DNS:{sni},DNS:localhost,IP:127.0.0.1,IP:::1"
    leaf_ext = [
        "-addext",
        san,
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "keyUsage=critical,digitalSignature",
        "-addext",
        "extendedKeyUsage=serverAuth",
    ]
    roots = {
        "ecdsa": (
            ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
            ["-sha256"],
            "LatticeZero Lab CA (ECDSA P-256)",
        ),
        # ML-DSA signs the message directly (no external digest option).
        "mldsa65": (["-algorithm", "ML-DSA-65"], [], "LatticeZero Lab CA (ML-DSA-65)"),
    }
    for name, (keyalg, digest, cn) in roots.items():
        ca_key, ca_crt = out / f"ca-{name}.key", out / f"ca-{name}.crt"
        run(openssl, "genpkey", *keyalg, "-out", str(ca_key))
        _private(ca_key)
        run(
            openssl,
            "req",
            "-config",
            str(cnf),
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            *digest,
            "-days",
            str(CA_DAYS),
            "-subj",
            f"/O=LatticeZero Lab/CN={cn}",
            *ca_ext,
            "-out",
            str(ca_crt),
        )
        leaf_key, leaf_crt = out / f"{name}.key", out / f"{name}.crt"
        run(openssl, "genpkey", *keyalg, "-out", str(leaf_key))
        _private(leaf_key)
        run(
            openssl,
            "req",
            "-config",
            str(cnf),
            "-x509",
            "-new",
            "-key",
            str(leaf_key),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            *digest,
            "-days",
            str(LEAF_DAYS),
            "-subj",
            f"/O=LatticeZero Lab/CN={sni}",
            *leaf_ext,
            "-out",
            str(leaf_crt),
        )
    for name in roots:
        (out / f"ca-{name}.key").unlink()
    bundle = (out / "ca-ecdsa.crt").read_text() + (out / "ca-mldsa65.crt").read_text()
    (out / "ca.crt").write_text(bundle)
    if os.name == "posix":  # certificates are public; leaf keys stay 0600
        for public in ("ca.crt", "ca-ecdsa.crt", "ca-mldsa65.crt", "ecdsa.crt", "mldsa65.crt"):
            os.chmod(out / public, 0o644)
    publish_ca(out, ca_out)
    (out / "lab-pki.json").write_text(json.dumps({"sni": sni, "generated_at": int(time.time())}))
    log(f"generated lab PKI in {out}")


def publish_ca(out: Path, ca_out: Path | None) -> None:
    """Copy only the CA bundle to a directory other services may read (no keys go there)."""
    if ca_out is None:
        return
    ca_out.mkdir(parents=True, exist_ok=True)
    target = ca_out / "ca.crt"
    target.write_text((out / "ca.crt").read_text())
    if os.name == "posix":
        os.chmod(target, 0o644)


def parse_ports(text: str | None) -> dict[str, int]:
    ports = dict(DEFAULT_PORTS)
    if not text:
        return ports
    text = text.strip()
    if text.startswith("{"):
        items = json.loads(text).items()
    else:
        items = (part.split("=", 1) for part in text.split(",") if part.strip())
    for key, value in items:
        key = key.strip()
        if key not in ENDPOINTS:
            raise SystemExit(f"unknown endpoint id {key!r}")
        ports[key] = int(value)
    return ports


def port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class Supervisor:
    def __init__(self, openssl: str, out: Path, bind: str, ports: dict[str, int]) -> None:
        self.openssl, self.out, self.bind, self.ports = openssl, out, bind, ports
        self.procs: dict[str, subprocess.Popen] = {}
        self.backoff: dict[str, float] = dict.fromkeys(ENDPOINTS, 1.0)
        self.started_at: dict[str, float] = {}
        self.stop = threading.Event()
        (out / "logs").mkdir(parents=True, exist_ok=True)

    def argv(self, eid: str) -> list[str]:
        spec = ENDPOINTS[eid]
        host = f"[{self.bind}]" if ":" in self.bind else self.bind
        return [
            self.openssl,
            "s_server",
            "-accept",
            f"{host}:{self.ports[eid]}",
            "-www",
            "-tls1_3",
            "-cert",
            str(self.out / f"{spec['cert']}.crt"),
            "-key",
            str(self.out / f"{spec['cert']}.key"),
            "-groups",
            spec["groups"],
            "-quiet",
        ]

    def start(self, eid: str) -> None:
        logf = open(self.out / "logs" / f"{eid}.log", "ab")  # noqa: SIM115 — handed to the child
        kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": logf}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        self.procs[eid] = subprocess.Popen(self.argv(eid), **kwargs)
        logf.close()
        log(
            f"{eid}: s_server pid {self.procs[eid].pid} on {self.bind}:{self.ports[eid]} "
            f"groups={ENDPOINTS[eid]['groups']}"
        )

    def probe_host(self) -> str:
        wildcard = {"0.0.0.0": "127.0.0.1", "": "127.0.0.1", "::": "::1"}  # readiness probe only
        return wildcard.get(self.bind, self.bind)

    def wait_ready(self, timeout: float = 20.0) -> bool:
        probe_host = self.probe_host()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if all(port_open(probe_host, p) for p in self.ports.values()):
                return True
            if any(p.poll() is not None for p in self.procs.values()):
                return False
            time.sleep(0.1)
        return False

    def write_state(self) -> None:
        state = {
            "pid": os.getpid(),
            "bind": self.bind,
            "ca_file": str(self.out / "ca.crt"),
            "endpoints": {
                e: {"port": self.ports[e], "pid": p.pid, "groups": ENDPOINTS[e]["groups"]}
                for e, p in self.procs.items()
            },
        }
        (self.out / "lab-state.json").write_text(json.dumps(state, indent=2))

    def loop(self) -> None:
        restart_at: dict[str, float] = {}
        while not self.stop.is_set():
            for eid, proc in list(self.procs.items()):
                if proc.poll() is None:
                    continue
                now = time.monotonic()
                if eid not in restart_at:
                    restart_at[eid] = now + self.backoff[eid]
                    log(
                        f"{eid}: exited with {proc.returncode} at {time.strftime('%H:%M:%S')}; "
                        f"restarting in {self.backoff[eid]:.0f} s"
                    )
                    self.backoff[eid] = min(self.backoff[eid] * 2, 30.0)
                elif now >= restart_at[eid]:
                    del restart_at[eid]
                    self.start(eid)
                    self.write_state()
                    self.started_at[eid] = now
            for eid, t in list(self.started_at.items()):
                if time.monotonic() - t > 60 and self.procs[eid].poll() is None:
                    self.backoff[eid] = 1.0  # stable again: reset backoff
                    del self.started_at[eid]
            self.stop.wait(0.5)

    def shutdown(self) -> None:
        for proc in self.procs.values():
            if proc.poll() is None:
                proc.terminate()
        for proc in self.procs.values():
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        with contextlib.suppress(OSError):
            (self.out / "lab-state.json").unlink()
        log("stopped")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=os.environ.get("LZ_TLS_LAB_OUT", str(REPO_ROOT / "var" / "tls-lab")))
    ap.add_argument(
        "--bind",
        default=os.environ.get("LZ_TLS_LAB_BIND", "127.0.0.1"),
        help="listen address (use 0.0.0.0 inside a container)",
    )
    ap.add_argument(
        "--ports",
        default=os.environ.get("LZ_TLS_LAB_PORTS"),
        help='e.g. "classical=8441,hybrid=8442,pq-auth=8443" or JSON',
    )
    ap.add_argument("--sni", default=os.environ.get("LZ_TLS_LAB_SNI", "lab.latticezero.test"))
    ap.add_argument(
        "--ca-out",
        default=os.environ.get("LZ_TLS_LAB_CA_OUT"),
        help="also copy ca.crt here, for services that must not see the lab keys",
    )
    ap.add_argument("--openssl", default=None)
    ap.add_argument("--regen", action="store_true", help="regenerate the lab PKI")
    ap.add_argument("--certs-only", action="store_true", help="generate certificates and exit")
    ap.add_argument("--stop-on-stdin-eof", action="store_true", help="shut down when stdin closes")
    args = ap.parse_args(argv)

    openssl = find_openssl(args.openssl)
    out = Path(args.out).resolve()
    ca_out = Path(args.ca_out).resolve() if args.ca_out else None
    if args.regen or not certs_current(openssl, out, args.sni):
        generate_pki(openssl, out, args.sni, ca_out)
    else:
        publish_ca(out, ca_out)
    if args.certs_only:
        return 0

    sup = Supervisor(openssl, out, args.bind, parse_ports(args.ports))

    def _stop(*_a) -> None:
        sup.stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _stop)
    if args.stop_on_stdin_eof:

        def _watch() -> None:
            try:
                while sys.stdin.read(1024):
                    pass
            except (OSError, ValueError):
                pass
            sup.stop.set()

        threading.Thread(target=_watch, daemon=True).start()

    busy = [f"{e}:{p}" for e, p in sup.ports.items() if port_open(sup.probe_host(), p, 0.3)]
    if busy:
        log(f"port(s) already in use: {', '.join(busy)} — is another lab running?")
        return 2
    for eid in ENDPOINTS:
        sup.start(eid)
    try:
        if not sup.wait_ready():
            log("endpoints failed to start (port in use or OpenSSL error); see logs/ in the output dir")
            return 2
        sup.write_state()
        print("READY " + json.dumps({e: sup.ports[e] for e in ENDPOINTS}), flush=True)
        sup.loop()
    finally:
        sup.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
