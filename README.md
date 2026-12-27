# Project 03 — Digital Forensics Investigation Workbench

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-digital-forensics-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-digital-forensics-workbench/actions/workflows/ci.yml)

> **Mirage** — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security
> Cyber Security student at the University of Mines and Technology (UMaT), Ghana; completed cybersecurity practical labs; **awaiting** NextPath Ghana certificate (not awarded).

**Status:** Built & locally verified · Independent QA pending · Synthetic training data only

[![Status: Built - QA Pending](https://img.shields.io/badge/status-built%20%7C%20QA%20pending-yellow)](#testing)
[![Python 3.11](https://img.shields.io/badge/python-3.11-blue)](#technology-stack)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

---

## 2. Overview / Problem Statement / Why It Matters

Incident-response trainees and small teams often track evidence using folders and spreadsheets. That makes it hard to prove what was acquired, whether a file changed, who held custody, and how conclusions were reached. This workbench provides a local, source-readable platform that enforces the core forensic principles: **original evidence integrity**, **working-copy separation**, **append-only chain of custody**, and **auditable reporting**.

Every artefact in this repository is fabricated training material (RFC 5737 documentation IP ranges, invented hostnames and logs). No real private data, real credentials, or real malware are used.

## 3. Features

- **Local authentication & RBAC** — PBKDF2-HMAC-SHA256 hashed accounts (`admin`, `investigator`, `viewer`), signed time-limited session tokens, CSRF protection, and full audit logging of actions with actor, role, UTC timestamp, target and detail.
- **Case lifecycle** — `OPEN → ACTIVE → CLOSED` state machine (`OPEN → CLOSED` administrative closure permitted); terminal `CLOSED` state; parameterised SQLite persistence.
- **Evidence inventory with strict ORIGINAL / WORKING separation** — originals written once under `evidence_vault/originals/`, examination copies under `evidence_vault/working/`; SHA-256, size, category, acquisition time, source description and notes recorded; SQLite triggers prevent record updates or deletion.
- **SHA-256 integrity verification** — `INTACT`, `TAMPERED`, or `MISSING` results persisted with timestamp and actor; demo tampers a working copy to demonstrate detection while the original stays intact.
- **Append-only chain of custody** — transfer events (from/to, reason, timestamp, actor, case/evidence link) with no update/delete endpoints and DB-level triggers; separate evidence access history (`VIEW`, `DOWNLOAD`, `HASH_CHECK`, `METADATA`).
- **Notes & unified timeline** — investigator notes plus chronological merge of case, evidence, integrity, custody, note and audit events.
- **Reports** — Markdown, HTML and JSON case reports generated from live SQLite data: evidence table with hash status, integrity history, chain of custody, notes, access history, unified timeline and conclusions.
- **Server-rendered UI** — FastAPI + Jinja2 autoescaped templates: login, cases, case detail, evidence list/detail with verify button, custody log, timeline, notes form and report downloads.

## 4. Technology Stack

| Layer | Technology |
|---|---|
| Web / API | FastAPI 0.168.4, Starlette 1.11.2, Uvicorn 0.58.0 |
| Templates | Jinja2 3.1.6 (autoescape) |
| Security | `hashlib.pbkdf2_hmac`, `itsdangerous` 2.2.0 signed sessions, CSRF nonces |
| Validation | Pydantic v2, `python-multipart` 0.0.37 |
| Persistence | Python 3.11 stdlib `sqlite3` (WAL, FK, immutability triggers) |
| Testing | pytest 9.2.0 + FastAPI `TestClient` (`httpx` 0.29.0) |

No external database, paid service, or build step required.

## 5. Architecture

```mermaid
flowchart TB
    subgraph Client["Client / Browser / TestClient"]
        UI["Jinja2 Server-Rendered UI"]
        API["JSON API / CLI / Demo"]
    end
    subgraph App["FastAPI Application (src/forensics/)"]
        Auth["auth.py + security.py<br/>PBKDF2 · signed sessions · CSRF · RBAC"]
        Domain["cases.py · evidence.py · custody.py<br/>notes.py · reports.py"]
        Tpl["Autoescaped Templates"]
    end
    subgraph Store["Local Storage"]
        DB[("SQLite: data/forensics.db<br/>audit + append-only triggers")]
        Vault["data/evidence_vault/<br/>originals/ · working/"]
        Rep["Generated Reports<br/>MD · HTML · JSON"]
    end
    UI --> Auth
    API --> Auth
    Auth --> Domain
    Domain --> Tpl --> UI
    Domain -->|"parameterized SQL"| DB
    Domain -->|"confined paths, bounded bytes"| Vault
    Domain --> Rep
```

Full trust boundaries, data flow diagrams and module responsibilities: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** · Design rationale and data model: **[docs/DESIGN.md](docs/DESIGN.md)**.

## 6. Installation & Configuration

See **[docs/SETUP.md](docs/SETUP.md)** for verified commands. Quickstart:

```powershell
cd "C:\Users\ALIENWARE\Desktop\New folder\mirage-portfolio\mirage-digital-forensics-workbench"
python -m pip install -r requirements.txt
Copy-Item .env.example .env   # set FORENSICS_SECRET_KEY to a long random string
$env:PYTHONPATH = "src"
python -m forensics.cli init-db
python scripts/run_demo.py
python -m pytest -q
```

Run the web UI: `python -m forensics.cli serve --host 127.0.0.1 --port 8000` → `http://127.0.0.1:8000/login`.

## 7. Usage & Reproducible Demonstration

`python scripts/run_demo.py` builds an isolated temporary database and vault and executes the full `CASE-TRAINING-001` synthetic scenario:

1. Create admin / investigator / viewer accounts and verify authentication.
2. Create a case, transition `OPEN → ACTIVE`, reject an illegal transition.
3. Acquire 4 fabricated ORIGINAL files from `samples/` with SHA-256 hashes.
4. Verify all originals (`INTACT`).
5. Create a WORKING copy and verify it (`INTACT`).
6. Append 3 chain-of-custody transfers.
7. Add investigator notes and log view/download access.
8. Tamper **only the WORKING copy** on disk → `TAMPERED`, while ORIGINAL stays `INTACT`.
9. Attempt to mutate an evidence record via API → `403`, audited as `EVIDENCE_MODIFICATION_DENIED`.
10. Close the case, reject `CLOSED → ACTIVE`, generate final Markdown/HTML/JSON reports.
11. Verify 24 HTML UI + API route checks via `TestClient`.

The demo writes real transcripts and generated reports under `evidence/`. CLI utilities: `python -m forensics.cli {init-db,create-user,list-cases,verify,report,serve}`. API details: **[docs/API.md](docs/API.md)**.

### Screenshot — generated forensic case report

![Forensic Case Report CASE-TRAINING-001 — closed training case with evidence inventory and hash status](docs/screenshots/case-report.png)

*Genuine capture of the HTML report generated by the application from the synthetic demonstration case (`evidence/sample-case-report.html`).*

## 8. Testing

Exact command executed: `python -m pytest -q` (exit code `0`).
**Actual result: 45 passed, 0 skipped, 0 failed** (the symlink-escape test executes on every platform: real symlink where permitted, NTFS junction fallback on unprivileged Windows — see [docs/LIMITATIONS.md](docs/LIMITATIONS.md)). Full raw output: **[evidence/test-results.txt](evidence/test-results.txt)**.

Coverage includes: PBKDF2 hashing & signed-session tamper/expiry, RBAC on API and UI, audit records, case state machine, ORIGINAL vs WORKING separation, intact/tampered/missing SHA-256 checks, DB-trigger immutability, append-only custody, notes, chronological timeline, report content & HTML escaping, traversal/upload/CSRF/SQL-injection security tests, and end-to-end API + UI `TestClient` integration.

## 9. Security Considerations & Authorized Use

- Synthetic, fabricated local data only; no real private data, credentials, malware, unauthorized scanning, or exploitation.
- PBKDF2 hashed passwords, signed time-limited sessions, CSRF nonce on cookie writes, server-side RBAC, parameterized SQL, Jinja2 autoescaping, bounded uploads and strict vault path confinement.
- ORIGINAL evidence written once and protected from record mutation by SQLite triggers; tamper detection is demonstrated on a working copy.
- Set a persistent `FORENSICS_SECRET_KEY` for any multi-restart use; otherwise sessions are ephemeral.
- Full controls and threat model: **[docs/SECURITY.md](docs/SECURITY.md)**. Known limitations: **[docs/LIMITATIONS.md](docs/LIMITATIONS.md)**.

## 10. Skills Demonstrated

- Digital forensics fundamentals: evidence acquisition, SHA-256 hashing, write-once originals vs working copies, tamper detection.
- Chain-of-custody design with append-only immutable records and audit trails.
- Secure Python 3.11 / FastAPI development: authentication, RBAC, CSRF, input validation, path confinement, Jinja2 autoescaping.
- SQLite schema design with WAL, foreign keys, parameterized queries, and immutability triggers.
- Automated testing with pytest and FastAPI `TestClient`, reproducible demo scripting, and technical documentation.

## 11. Limitations & Future Improvements

Local filesystem trust (no hardware write-blocker or WORM storage), single-node SQLite, ephemeral default signing key, no HTTPS/TLS layer or rate limiting, no user deactivation UI, no RFC 3161 timestamping, and no independent QA review yet. See **[docs/LIMITATIONS.md](docs/LIMITATIONS.md)** for the full list and roadmap.

## 12. Screenshots / Demonstration Evidence Links

- **[evidence/demo-transcript.txt](evidence/demo-transcript.txt)** — real end-to-end scenario output.
- **[evidence/ui-route-checks.txt](evidence/ui-route-checks.txt)** — real `TestClient` UI route verification results.
- **[evidence/test-results.txt](evidence/test-results.txt)** — exact `python -m pytest -q` output.
- **[evidence/sample-case-report.md](evidence/sample-case-report.md)** · **[HTML](evidence/sample-case-report.html)** · **[JSON](evidence/sample-case-report.json)** — generated from live DB data.
- **[samples/README.md](samples/README.md)** — synthetic dataset descriptions.

No screenshots were captured because verification used `TestClient` rather than a live browser session.

## 13. License & Contribution Guidance

MIT — see **[LICENSE](LICENSE)**. Contributions welcome under **[CONTRIBUTING.md](CONTRIBUTING.md)** (synthetic data only, tests + docs required for behavioural changes).

---
*Built by Mirage — Cyber Security student at UMaT, Ghana; awaiting NextPath Ghana certificate (not awarded). Independent QA pending; no QA approval is claimed.*
