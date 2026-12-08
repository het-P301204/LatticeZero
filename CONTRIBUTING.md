# Contributing to LatticeZero

Thanks for helping. LatticeZero's credibility rests on one rule: **every value it presents as measured must come from a real operation.** Contributions that simulate cryptographic output, scan results or benchmark numbers will not be merged.

## Ground rules

- **No hand-written cryptographic primitives.** Use pyca/cryptography or OpenSSL ≥ 3.5 (via `latticezero.native`).
- Keep terminology precise: ML-KEM is a key-encapsulation mechanism, not bulk encryption; hybrid TLS key exchange is not post-quantum authentication; a signature proves integrity and key possession, not legal identity.
- Never log, persist or export secrets, private keys, plaintext or uploaded file contents.
- Stay in scope: PQC lab, benchmarking, TLS assessment. Governance/risk/compliance features belong to a separate project.
- Format changes (`.lzero`, `.lzsig`, assessment export) require a version bump and a `docs/FORMATS.md` / schema update.

## Development setup

Prerequisites: Python 3.12, Node.js ≥ 24, and OpenSSL ≥ 3.5 shared libraries (Git for Windows ships them; Debian 13+, Ubuntu 25.10+, Fedora 42+ and Homebrew `openssl@3` do too).

```bash
python -m venv .venv
.venv/bin/pip install -r apps/api/requirements-dev.txt   # Windows: .venv\Scripts\pip
cd apps/web && npm ci && cd ../..
```

Run everything (TLS lab + API + web): `scripts/dev.sh` or `scripts\dev.ps1`. See the README for details.

## Checks before opening a pull request

```bash
.venv/bin/ruff check apps/api
.venv/bin/python -m pytest -q apps/api/tests
cd apps/web && npm run lint && npm run typecheck && npm test
```

UI changes: run the Playwright suite (`npm run test:e2e` with the stack running) and check both themes, keyboard navigation, reduced motion and a 375 px viewport.

## Commit style

Conventional, imperative subject lines (`fix(scanner): reject NAT64-embedded loopback`). Reference issues where relevant. Update `CHANGELOG.md` under "Unreleased".

## Licence

By contributing you agree that your contributions are licensed under the Apache License 2.0.
