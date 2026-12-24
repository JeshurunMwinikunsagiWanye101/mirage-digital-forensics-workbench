# API Reference — Mirage Digital Forensics Investigation Workbench

Base URL: `http://127.0.0.1:8000` · Interactive OpenAPI: `/docs` · All timestamps UTC ISO-8601 (`...Z`).

## Authentication

Obtain a signed bearer token via `POST /api/auth/login` and send `Authorization: Bearer <token>` on protected requests. Alternatively, log in via the HTML form `/login` to obtain cookies (`mirage_session`, `mirage_csrf`); cookie-authenticated state-changing requests must include `X-CSRF-Token: <mirage_csrf>` (or hidden `csrf_token` form field).

```json
POST /api/auth/login
{"username": "inv1", "password": "SyntheticTestPass!2026"}
-> {"access_token": "...", "csrf_token": "...", "token_type": "bearer", "user": {...}}
```

| Method | Path | Roles | Description |
|---|---|---|---|
| GET | `/api/health` | public | Health + version |
| POST | `/api/auth/login` | public | Authenticate and issue signed token |
| POST | `/api/auth/logout` | all | Audit logout |
| GET | `/api/auth/me` | all | Current user + CSRF nonce |
| GET | `/api/users` | admin | List local accounts |
| POST | `/api/users` | admin | Create account (`username`, `password`, `role`, `display_name`) |
| GET | `/api/audit` | admin | Append-only audit log (`?limit=`, max 1000) |

## Cases

| Method | Path | Roles | Description |
|---|---|---|---|
| GET | `/api/cases` | all | List cases with evidence/custody counts |
| POST | `/api/cases` | admin, investigator | Create case in `OPEN` status |
| GET | `/api/cases/{case_id}` | all | Case + evidence + custody + notes |
| PATCH | `/api/cases/{case_id}` | admin, investigator | Update title/description/lead (denied if `CLOSED`) |
| POST | `/api/cases/{case_id}/status` | admin, investigator | Enforced transition `OPEN -> ACTIVE -> CLOSED` (`OPEN -> CLOSED` allowed) |

Case ID pattern: `CASE-[A-Za-z0-9_-]{1,40}`. Illegal transitions return `400` and are audited as `CASE_STATUS_TRANSITION_DENIED`.

## Evidence

| Method | Path | Roles | Description |
|---|---|---|---|
| GET | `/api/evidence` | all | Inventory (`?case_id=`) with latest integrity status |
| POST | `/api/evidence` | admin, investigator | Acquire ORIGINAL from base64 `content_b64` (bounded size) |
| GET | `/api/evidence/{evidence_id}` | all | Metadata + checks + access history; logs `VIEW` |
| POST | `/api/evidence/{evidence_id}/verify` | admin, investigator | SHA-256 check -> `INTACT`/`TAMPERED`/`MISSING`; logs `HASH_CHECK` |
| POST | `/api/evidence/{evidence_id}/working-copy` | admin, investigator | Create examination copy under `working/` |
| GET | `/api/evidence/{evidence_id}/download` | all | Return bytes; logs `DOWNLOAD` |
| PUT/PATCH/DELETE | `/api/evidence/{evidence_id}` | admin, investigator | Always `403`, logs `EVIDENCE_MODIFICATION_DENIED` |
| GET | `/api/access` | all | Evidence access history (`?case_id=`) |

Example acquisition payload:

```json
{
  "case_id": "CASE-E2E-001",
  "evidence_id": "EV-API-001",
  "filename": "sample.log",
  "category": "log",
  "content_b64": "U1lOVEhFVElDIEVWSURFTkNFXG4=",
  "source_description": "Synthetic lab file",
  "acquisition_notes": "Training acquisition"
}
```

## Custody, Notes, Timeline & Reports

| Method | Path | Roles | Description |
|---|---|---|---|
| GET | `/api/custody` | all | All custody events (`?case_id=`) |
| GET | `/api/cases/{case_id}/custody` | all | Case custody events |
| POST | `/api/cases/{case_id}/custody` | admin, investigator | Append transfer (`from_custodian`, `to_custodian`, `reason`, optional `evidence_id`, `event_time`) |
| GET | `/api/cases/{case_id}/notes` | all | List notes |
| POST | `/api/cases/{case_id}/notes` | admin, investigator | Append note (`body`) |
| GET | `/api/cases/{case_id}/timeline` | all | Chronological merged timeline |
| GET | `/api/cases/{case_id}/report` | all | Full report data JSON |
| GET | `/api/cases/{case_id}/report/{fmt}` | all | Download `md`, `html`, or `json` report attachment |

No `PUT`, `PATCH`, or `DELETE` endpoint exists for custody events; SQLite triggers also block updates/deletes on `custody_events` and `audit_log`.

## HTML UI Routes

`/login`, `/logout`, `/cases`, `/cases/new`, `/cases/{case_id}`, `/cases/{case_id}/custody`, `/cases/{case_id}/timeline`, `/cases/{case_id}/report`, `/evidence`, `/evidence/new`, `/evidence/{evidence_id}`, `/reports/{case_id}.{md|html|json}`. Unauthenticated requests redirect to `/login`; role denials render HTTP 403 HTML.
