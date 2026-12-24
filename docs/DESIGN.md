# DESIGN — Mirage Digital Forensics Investigation Workbench (Project 03)

**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security
**Student:** University of Mines and Technology (UMaT), Ghana; completed cybersecurity practical labs; awaiting NextPath Ghana certificate (not awarded).
**Status:** Built and locally verified (see `evidence/test-results.txt` and `evidence/demo-transcript.txt`). Independent QA pending.
**Date:** 2026-12-24

---

## 1. Problem Statement

Small incident-response and training teams frequently handle evidence with ad-hoc folders and spreadsheet logs. That makes it difficult to prove:

- which file was originally acquired and whether it was ever modified,
- who held custody of an item at a given time and why,
- whether an examination copy diverged from the acquired original,
- what conclusions were drawn and from which artefacts.

Real forensic tooling exists, but a self-contained, auditable, source-readable training workbench is useful for demonstrating the *principles* of evidence integrity and chain of custody in a controlled synthetic lab.

## 2. Users & Roles

| Role | Capabilities | Denied |
|---|---|---|
| `admin` | All investigator actions + user management + full audit log access | — |
| `investigator` | Create/manage cases, acquire evidence, create working copies, verify hashes, record custody transfers, write notes, generate/download reports | User management, global audit log |
| `viewer` | Read cases, evidence metadata, custody log, timeline, notes, download reports/evidence with access logging | Every state-changing action, verification, user/audit access |

All accounts are local, hashed with PBKDF2-HMAC-SHA256 (310,000 iterations, per-user random salt) and protected by signed, time-limited session tokens.

## 3. Functional Requirements

1. **Authentication & RBAC** — password login, signed session token, role enforcement on both JSON API and server-rendered HTML routes; every state-changing or sensitive action recorded in an append-only audit log with actor, role, UTC timestamp, action, target, and detail.
2. **Case management** — case ID, title, description, status (`OPEN`, `ACTIVE`, `CLOSED`), lead investigator, `created_at`/`updated_at` in UTC ISO-8601; documented, enforced state machine.
3. **Evidence inventory** — strict separation between `ORIGINAL` (read-only reference to the acquired file in `evidence_vault/originals`) and `WORKING` (examination copy in `evidence_vault/working`). Metadata: filename, category, size, acquisition time, source description, SHA-256, kind, parent evidence, acquisition notes. No update/delete API; SQLite triggers block mutation/deletion of evidence rows; any denied modification attempt is audited.
4. **SHA-256 integrity verification** — recompute file hash and compare to recorded hash, persist `INTACT` / `TAMPERED` / `MISSING` result with UTC timestamp and actor; demo tampers a working copy to prove detection.
5. **Chain of custody** — append-only custody transfers (`from_custodian`, `to_custodian`, `reason`, timestamp, actor, case/evidence link); no update/delete endpoints or triggers; separate evidence access history for every view, download and hash check.
6. **Notes & unified timeline** — investigator notes plus a chronological timeline merging case lifecycle events, custody events, notes, integrity checks, evidence acquisitions, and report generation.
7. **Reports** — Markdown, HTML and JSON case reports generated from live SQLite data (case details, evidence table with current hash status, chain of custody, timeline, notes, conclusions, access history, audit trail) plus exportable investigation summary.
8. **Server-rendered UI** — FastAPI + Jinja2 (autoescape on): login, case list, case detail, evidence list/detail with verify button, custody log, timeline, notes form, report downloads. All views render live SQLite data.
9. **Synthetic demo** — fabricated `training-lab` case with 4 synthetic evidence files, hashes, custody transfers, notes, tamper detection on a working copy, generated reports, and reproducible `scripts/run_demo.py`.

## 4. Non-Functional Requirements

- **Persistence:** SQLite (stdlib `sqlite3`), WAL mode, foreign keys enabled, 100% parameterized queries.
- **Time:** UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) everywhere.
- **Path safety:** all vault paths resolved and constrained inside the configured vault root; filename sanitisation; traversal (`..`, absolute paths, symlink escapes) rejected; bounded upload size (`FORENSICS_MAX_UPLOAD_BYTES`, default 1 MiB).
- **Web safety:** Jinja2 autoescaping, `HttpOnly`/`SameSite=Lax` session cookie, signed CSRF token required on cookie-authenticated state-changing requests, generic error responses (no stack traces).
- **Auditability:** audit log and custody/evidence/integrity/access records are append-only at the API layer and, for the critical tables, also protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers.
- **Dependencies:** Python 3.11, FastAPI, Uvicorn, Jinja2, itsdangerous, Pydantic, httpx/python-multipart (tests + uploads), pytest. No Docker daemon, external DB, or paid service required.

## 5. Dependencies & Environment

Verified build environment: Python 3.11.9; `fastapi==0.168.4`, `starlette==1.11.2`, `uvicorn==0.58.0`, `pytest==9.2.0`, `jinja2==3.1.6`, `itsdangerous==2.2.0`, `httpx==0.29.0`, `python-multipart==0.0.37`. Docker daemon not running; no container build executed locally.

## 6. Data Model

```
users(id, username UNIQUE, password_hash, role, display_name, active, created_at)
cases(id PK, title, description, status, lead_investigator, created_at, updated_at)
evidence(id PK, case_id FK, filename, category, size_bytes, acquisition_time,
         source_description, sha256, kind ORIGINAL|WORKING, parent_evidence_id FK,
         acquisition_notes, vault_relpath UNIQUE, created_by, created_at)
integrity_checks(id PK, evidence_id FK, case_id FK, result INTACT|TAMPERED|MISSING,
                 expected_sha256, observed_sha256, checked_at, actor, actor_role, notes)
custody_events(id PK, case_id FK, evidence_id FK NULL, from_custodian, to_custodian,
               reason, event_time, actor, actor_role, created_at)
notes(id PK, case_id FK, author, author_role, body, created_at)
evidence_access(id PK, evidence_id FK, case_id FK, actor, actor_role,
                access_type VIEW|DOWNLOAD|HASH_CHECK|METADATA, detail, accessed_at)
audit_log(id PK, timestamp, actor, actor_role, action, target_type, target_id, detail)
```

Immutability controls: `BEFORE UPDATE` and `BEFORE DELETE` triggers on `evidence`, `custody_events`, and `audit_log`. Integrity checks, notes, and access history are append-only by application design (insert-only DAO functions, no update/delete routes).

### Case Status State Machine

```
OPEN ──► ACTIVE ──► CLOSED (terminal)
  └────────────────► CLOSED (administrative closure)
```

Illegal transitions (e.g. `CLOSED -> ACTIVE`, `ACTIVE -> OPEN`, same-status) raise a validation error and are audited as `CASE_STATUS_TRANSITION_DENIED`.

## 7. Security Requirements

1. PBKDF2-HMAC-SHA256 password hashing with 16-byte random salt and constant-time comparison; no plaintext passwords stored or logged.
2. Session tokens signed with `itsdangerous.URLSafeTimedSerializer` using `FORENSICS_SECRET_KEY` (ephemeral random dev key if unset, with startup warning); TTL enforced and user re-checked in DB on every request; token includes a CSRF nonce.
3. RBAC enforced centrally via `require_role(...)` dependency for API routes and server-side checks in every HTML route; UI hides forbidden controls but server-side enforcement is authoritative.
4. Parameterized SQL only; strict input validation via Pydantic schemas and form validation.
5. Vault path confinement, sanitised filenames, bounded upload bytes, and rejection of symlink escapes.
6. HTML autoescaping in all Jinja2 templates; generated HTML reports escape all DB-sourced strings.
7. Structured logging to stderr with timestamps; secrets and file payloads never logged.

## 8. Acceptance Criteria

- `python -m pytest -q` passes with meaningful coverage of auth/RBAC, case lifecycle, integrity (intact/tampered/missing), original immutability, append-only custody, path traversal, notes, timeline, report content and API/UI integration.
- `python scripts/run_demo.py` completes the full scenario and produces real `evidence/demo-transcript.txt` and generated reports under `evidence/`.
- UI routes verified live via FastAPI `TestClient`; results recorded.
- `git status` clean at handoff; no hardcoded secrets or real data.

## 9. Implementation Plan (completed order)

1. `docs/DESIGN.md`, `docs/ARCHITECTURE.md` (this phase).
2. Configuration, SQLite schema + DB layer, security primitives, auth.
3. Domain modules: cases, evidence, custody, reports, schemas, CLI, web.
4. Synthetic samples and reproducible demo script.
5. Pytest suite; run and capture exact output.
6. Setup/security/limitations/API docs, README, supporting files.
7. Git initialisation with meaningful commits; clean tree.
