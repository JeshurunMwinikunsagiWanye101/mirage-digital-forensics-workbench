# QA & Security Review — Mirage Digital Forensics Investigation Workbench (P03)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** An independent QA subagent was launched but the platform returned “Free usage limit reached” before it could run. This review is therefore **not independent-subagent QA**; it is a separate verification pass performed after the builder finished, with builder claims re-executed rather than accepted. This limitation is recorded in the programme master report.
**Date:** 2026-12-25
**Target:** `mirage-digital-forensics-workbench`

## Commands executed by reviewer

| Check | Command | Result |
|---|---|---|
| Tests | `python -m pytest -q` | **44 passed, 1 skipped, 0 failed** (exit 0). Skip is the Windows symlink-escape test requiring elevated privilege (`WinError 1314`) — legitimate and documented. Saved in `evidence/test-results.txt` |
| Lint (initial) | `ruff check src tests` | 37–42 errors (exit 1) |
| Lint (after fix) | `ruff check src tests` | **All checks passed** (exit 0), saved in `evidence/lint-results.txt` |
| Bandit (initial) | `bandit -r src -q` | 29 × B101 (assert), 1 × B105, 1 × B608 (exit 1). No HIGH-severity issues; “High” in console output was confidence, not severity |
| Bandit (after fix) | `bandit -r src -q` | exit 0 (two justified suppressions, see F-03/F-04) |
| Demo | `python scripts/run_demo.py` | exit 0; fresh temp DB/vault; tampered working copy detected while original stays INTACT; **24/24 UI route checks PASS** incl. CSRF enforcement and 403 without CSRF. Saved in `evidence/demo-transcript.txt` and `evidence/ui-route-checks.txt` |
| Secrets | `git grep --cached` token/key patterns (excluding `evidence/`, `.env.example`) | No matches |

## Findings

### F-01 — MEDIUM — Production code used `assert` for invariants (fixed)
- 29 `assert` statements in `src/forensics/` (e.g. `assert ctx`, `assert row is not None`) would be stripped under `python -O` and crash with bare `AssertionError`.
- **Fix:** replaced with explicit `if … is None: raise RuntimeError(...)` checks in `web.py` (26 sites), `custody.py`, `evidence.py`, and `notes.py`. All tests still pass.

### F-02 — MEDIUM — Lint gate failing (fixed)
- Ruff reported unused imports/variables, implicit string concatenation, and other style errors across `src/` and `tests/`.
- **Fix:** safe auto-fixes plus reviewed unsafe fixes; file-level `# ruff: noqa: B008` added to `web.py` because FastAPI `Depends()` in parameter defaults is the framework idiom (all 15 sites are this single idiomatic pattern). Final ruff run is clean.

### F-03 — LOW — B608 on custody list query (accepted, justified)
- `custody.list_custody` interpolates clause constants (`case_id = ?`, `evidence_id = ?`) into SQL. Values are always bound parameters; clause text is internal-only.
- **Fix:** isolated the construction with a single `# nosec B608` and explanatory comment.

### F-04 — LOW — B105 false positive on OAuth token type (accepted)
- `"token_type": "bearer"` is the standard OAuth2 scheme name, not a credential.
- **Fix:** `# nosec B105` on that line.

### F-05 — LOW — Demo left duplicate report files (fixed)
- `scripts/run_demo.py` left both `<CASE_ID>-report.*` and `sample-case-report.*` (byte-identical) in `evidence/`.
- **Fix:** demo now removes the case-named originals after copying to the canonical `sample-case-report.*` names referenced by the README.

## Gate decisions

| Gate | Decision | Evidence |
|---|---|---|
| G1 Requirements | PASS | `docs/DESIGN.md`, `docs/ARCHITECTURE.md` |
| G2 Implementation | PASS | Cases, evidence vault (original vs working), SHA-256 verification, custody log, notes, timeline, reports, RBAC UI/API |
| G3 Testing | PASS | 44 passed / 1 legitimate skip, re-executed by reviewer |
| G4 Security review | PASS (F-03/F-04 notes) | Password hashing, CSRF, RBAC denials verified in demo (24/24); bandit exit 0 after justified suppressions |
| G5 Documentation | PASS | README + DESIGN/ARCHITECTURE/SETUP/SECURITY/LIMITATIONS/API complete |
| G6 Independent QA | CONDITIONAL | Performed by Director after builder; independent subagent unavailable (platform limit) — disclosed |
| G7 Publication readiness | PASS (pending final master verification) | No secrets; evidence regenerated from live runs |

## Decision

**CONDITIONAL PASS** — no CRITICAL or open HIGH findings; the only condition is the disclosed G6 delegation limitation.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-03: fixed all 14 Ruff findings in scripts/run_demo.py (unused imports/noqa, import sort). Ruff now clean over src tests scripts.
- Verification: pytest 44 passed, 1 skipped (unchanged legitimate Windows-symlink skip); ruff clean (src tests scripts); bandit -r src clean; demo re-run green with regenerated evidence.


## Addendum — Zero-skip completion (2026-12-27)

- Symlink-escape test no longer skips anywhere supported: real symlink first; on unprivileged Windows an NTFS junction fallback (mklink /J) exercises the identical Path.resolve() confinement assertions. Local: 45 passed, 0 skipped. Linux CI executes the real-symlink path.
- Verification: pytest 45 passed; ruff clean; bandit src clean.

