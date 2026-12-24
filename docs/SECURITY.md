# SECURITY — Controls, Threat Model & Authorized Use

## Authorized Use Statement

This workbench is an **educational, synthetic-data training platform**. It contains no real private data, real credentials, real malware, or real network telemetry. It performs no unauthorized scanning, exploitation, credential harvesting, persistence, or evasion. Use only with fabricated or explicitly authorized evidence.

## Controls Implemented

| Control | Implementation |
|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 16-byte random salt, 310,000 iterations default (100,000–150,000 in tests/demo), constant-time verification |
| Session security | `itsdangerous` signed token with 8-hour default TTL; signature, expiry and live DB user/role re-checked on every request; `HttpOnly` + `SameSite=Lax` cookie |
| CSRF | Random per-session CSRF nonce required in hidden form field (`csrf_token`) or `X-CSRF-Token` header for cookie-authenticated state-changing requests; Bearer-authenticated API calls are not cookie CSRF-exposed |
| RBAC | `admin` (all + user management + audit), `investigator` (case/evidence/custody/notes/report writes), `viewer` (read-only). Enforced server-side in `require_role()` dependencies and `_guard()` for HTML routes; UI hides controls as defence in depth |
| SQL safety | 100% parameterized `sqlite3` queries; foreign keys and WAL enabled |
| Path safety | `sanitize_filename()` rejects separators, `..`, reserved device names and control chars; `safe_vault_path()` resolves realpath and requires containment inside vault root; uploads bounded by `FORENSICS_MAX_UPLOAD_BYTES` (default 1 MiB) |
| XSS safety | Jinja2 autoescaping in all templates; HTML reports generated via autoescaping Jinja2 environment; Markdown cells HTML-escaped |
| Immutability | No UPDATE/DELETE endpoints for evidence, custody events or audit log; SQLite triggers abort `UPDATE`/`DELETE` on `evidence`, `custody_events`, `audit_log`; denied mutation attempts are audited |
| Error handling | Domain exceptions mapped to clean JSON/HTML errors without stack traces; structured stderr logging omits passwords, tokens and payloads |

## Threat Model (local training deployment)

| Threat | Mitigation |
|---|---|
| Viewer attempts write via API | `require_investigator` / `require_admin` dependency returns 403; audit log records role denial context |
| Forged or expired session cookie | Signature + TTL + DB role verification; tampered tokens rejected |
| Cross-site form POST using victim cookie | CSRF nonce check returns 403 |
| Path traversal in evidence filename or vault path | Strict filename regex and realpath containment; test suite covers `..`, absolute paths, traversal encodings |
| Silent alteration of acquired original | Originals stored once under `originals/` with exclusive create; no write endpoint targets existing files; DB triggers prevent record mutation; SHA-256 checks detect disk tampering |
| Tampered working copy mistaken for original | Working copies have distinct IDs and parent link; integrity status recorded per item; demo proves `TAMPERED` on working copy while original stays `INTACT` |
| XSS via note or metadata | Autoescaped templates and report rendering; test asserts `<script>` is escaped |

## Out of Scope / Operational Notes

- SQLite file and vault directory are protected only by local filesystem OS permissions; this is not a hardened multi-tenant server.
- Set a persistent `FORENSICS_SECRET_KEY` for any deployment spanning restarts; otherwise sessions are ephemeral by design.
- HTTPS termination, reverse-proxy headers, rate limiting, external SIEM forwarding, and hardware write-blockers are not implemented.
