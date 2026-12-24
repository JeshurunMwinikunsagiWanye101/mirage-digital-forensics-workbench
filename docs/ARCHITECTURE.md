# ARCHITECTURE — Mirage Digital Forensics Investigation Workbench

## 1. System Overview

A single-process, local-first forensic case and evidence integrity platform. FastAPI serves both a JSON REST API and a server-rendered Jinja2 HTML UI from the same service layer; all state lives in one SQLite database plus a confined filesystem evidence vault.

```mermaid
flowchart TB
    subgraph Client["Client / Browser / API Client"]
        Browser["Jinja2 HTML UI<br/>(login, cases, evidence, custody, timeline, reports)"]
        APIClient["API Client / CLI / Demo Script"]
    end

    subgraph TrustBoundary["Trust Boundary: FastAPI Application (src/forensics/web.py)"]
        Auth["Auth & RBAC Layer<br/>auth.py + security.py<br/>PBKDF2 + signed session + CSRF"]
        Schemas["Input Validation<br/>schemas.py (Pydantic) + form checks"]
        Domain["Domain Services<br/>cases.py · evidence.py · custody.py · reports.py"]
        Templates["Jinja2 Templates<br/>autoescape enabled"]
    end

    subgraph DataBoundary["Trust Boundary: Local Storage"]
        DB[("SQLite<br/>data/forensics.db<br/>WAL + FK + immutability triggers")]
        Vault["Evidence Vault<br/>data/evidence_vault/<br/>originals/ (read-only reference)<br/>working/ (examination copies)"]
        Reports["Generated Reports<br/>data/reports/ + evidence/"]
    end

    Browser -->|"cookie + CSRF form token"| Auth
    APIClient -->|"Bearer signed token"| Auth
    Auth --> Schemas --> Domain
    Domain --> Templates --> Browser
    Domain -->|"parameterized SQL"| DB
    Domain -->|"confined paths, bounded bytes"| Vault
    Domain --> Reports
```

## 2. Data Flow — Evidence Acquisition & Verification

```mermaid
sequenceDiagram
    actor Inv as Investigator
    participant Web as FastAPI / Service Layer
    participant DB as SQLite
    participant Vault as Evidence Vault

    Inv->>Web: POST /api/evidence (synthetic source file, metadata)
    Web->>Web: validate filename, category, size <= MAX_UPLOAD_BYTES
    Web->>Web: compute SHA-256 of source bytes
    Web->>Vault: write originals/<case_id>/<safe_name>
    Web->>DB: INSERT evidence(kind=ORIGINAL, sha256, vault_relpath)
    Web->>DB: INSERT audit_log + evidence_access
    Inv->>Web: POST /api/evidence/{id}/working-copy
    Web->>Vault: copy original -> working/<case_id>/<safe_name>
    Web->>DB: INSERT evidence(kind=WORKING, parent=original, sha256)
    Inv->>Web: POST /api/evidence/{id}/verify
    Web->>Vault: read bytes via confined path, recompute SHA-256
    Web->>DB: INSERT integrity_checks(INTACT|TAMPERED|MISSING)
    Web->>DB: INSERT evidence_access + audit_log
    Web-->>Inv: verification result + current status
```

## 3. Trust Boundaries & Security Controls

| Boundary | Controls |
|---|---|
| Client → Application | Signed time-limited token (`itsdangerous`), PBKDF2 password check, role checks, CSRF token for cookie-authenticated state-changing requests, Pydantic/form validation, bounded upload size |
| Application → Database | Parameterized SQL only, foreign keys ON, append-only triggers on `evidence`, `custody_events`, `audit_log`; UTC ISO-8601 timestamps |
| Application → Vault | `safe_vault_path()` realpath confinement inside vault root, sanitised filenames (no separators, `..`, control chars), no symlink escape, read-only treatment of originals (no write endpoint targets `originals/`) |
| Application → Templates | Jinja2 autoescape; `html.escape` on report HTML strings; no raw user HTML |
| Application → Reports | Report content derived from live DB rows; deterministic ordering; generated filenames constrained to `CASE-*` IDs |

**Original evidence immutability:** Original files are written exactly once during acquisition. No endpoint writes to an existing vault file — working copies are written to a separate directory, and tamper demonstration operates on a working copy only. Database triggers abort `UPDATE`/`DELETE` on `evidence` rows so recorded hashes and acquisition metadata cannot be silently altered.

## 4. Module Responsibilities

| Module | Responsibility |
|---|---|
| `config.py` | Environment-driven `Settings` (DB path, vault root, reports dir, secret key, upload limit, session TTL, PBKDF2 iterations) |
| `db.py` | SQLite connection management, `schema.sql` initialisation, `audit()` helper, append-only triggers |
| `security.py` | PBKDF2 hash/verify, SHA-256 file/bytes hashing, signed session tokens, CSRF token derivation, filename/path safety |
| `auth.py` | User CRUD, authentication, `require_role` FastAPI dependencies, web session helpers |
| `cases.py` | Case CRUD, status state machine, case audit events |
| `evidence.py` | Acquisition, working copies, confined reads, integrity verification, access history |
| `custody.py` | Append-only custody transfers and queries |
| `notes.py` | Investigator notes (create/list) |
| `reports.py` | Case data aggregation, unified chronological timeline, Markdown/HTML/JSON rendering, report export |
| `schemas.py` | Pydantic request/response models and validation constraints |
| `web.py` | FastAPI app factory, JSON API + server-rendered HTML routes, error handling |
| `cli.py` | Local CLI for DB init, user management, verification, reports, serving |

## 5. Deployment Note

Runs locally via `uvicorn forensics.web:app` (with `PYTHONPATH=src`) or `python -m forensics.cli serve`. No Docker daemon was available in the build environment, so no container build or image scan was executed locally.
