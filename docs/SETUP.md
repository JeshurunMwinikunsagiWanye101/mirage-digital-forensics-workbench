# SETUP — Mirage Digital Forensics Investigation Workbench

## Verified Environment

- Windows 10/11, PowerShell, Python 3.11.9 (`C:\Users\ALIENWARE\AppData\Local\Programs\Python\Python311\python.exe`).
- Installed packages used by this project (verified 2026-12-24): `fastapi==0.168.4`, `starlette==1.11.2`, `uvicorn==0.58.0`, `pytest==9.2.0`, `Jinja2==3.1.6`, `MarkupSafe==3.0.4`, `itsdangerous==2.2.0`, `httpx==0.29.0`, `python-multipart==0.0.37`, `pydantic` (bundled with FastAPI).
- Docker CLI present but **daemon not running**; no container build, compose run, or image scan was executed locally. All verification was local Python execution.

## 1. Install

```powershell
cd "C:\Users\ALIENWARE\Desktop\New folder\mirage-portfolio\mirage-digital-forensics-workbench"
python -m pip install -r requirements.txt
```

## 2. Configure

```powershell
Copy-Item .env.example .env
```

Edit `.env` and set `FORENSICS_SECRET_KEY` to a long random string, e.g.:

```powershell
$env:FORENSICS_SECRET_KEY = [Convert]::ToBase64String([byte[]](1..48 | ForEach-Object { Get-Random -Maximum 256 }))
```

If `FORENSICS_SECRET_KEY` is unset, the app generates an ephemeral random key on startup and logs a warning; sessions will invalidate on restart. Relative paths in `.env` resolve against the repository root.

## 3. Initialise Database and Create Accounts

Passwords are supplied via environment variables (never CLI arguments):

```powershell
$env:FORENSICS_NEW_USER_PASSWORD = "ReplaceWithSyntheticLabPassword!"
python -m forensics.cli --db data/forensics.db init-db   # requires PYTHONPATH=src
```

Easier with `PYTHONPATH` set once per shell:

```powershell
$env:PYTHONPATH = "src"
python -m forensics.cli init-db
$env:FORENSICS_NEW_USER_PASSWORD = "ReplaceWithSyntheticLabPassword!"
python -m forensics.cli create-user admin1 --role admin
python -m forensics.cli create-user inv1 --role investigator
python -m forensics.cli create-user view1 --role viewer
python -m forensics.cli list-cases
```

## 4. Run the Reproducible Demonstration

```powershell
python scripts/run_demo.py
```

This creates an isolated temporary SQLite DB and evidence vault, executes the full `CASE-TRAINING-001` scenario, verifies UI routes with FastAPI `TestClient`, and writes real outputs to:

- `evidence/demo-transcript.txt`
- `evidence/ui-route-checks.txt`
- `evidence/sample-case-report.md`, `evidence/sample-case-report.html`, `evidence/sample-case-report.json`

A synthetic ephemeral password is generated and printed in the transcript unless `FORENSICS_DEMO_PASSWORD` is set.

## 5. Run the Web Application

```powershell
$env:PYTHONPATH = "src"
$env:FORENSICS_SECRET_KEY = <generate-a-long-random-value>
python -m forensics.cli serve --host 127.0.0.1 --port 8000
# or: python -m uvicorn forensics.web:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/login` and sign in with a local account. Routes: `/login`, `/cases`, `/cases/new`, `/cases/{case_id}`, `/cases/{case_id}/custody`, `/cases/{case_id}/timeline`, `/cases/{case_id}/report`, `/evidence`, `/evidence/new`, `/evidence/{evidence_id}`, `/reports/{case_id}.{md|html|json}`. Interactive OpenAPI docs: `/docs`.

To seed the demo database persistently instead of a temporary one, set `FORENSICS_DB_PATH`, `FORENSICS_VAULT_DIR`, and `FORENSICS_SECRET_KEY` before running `scripts/run_demo.py` and modify the script's `TemporaryDirectory` usage if you want the demo to target persistent paths (by design the demo stays isolated from local data).

## 6. Run Tests

```powershell
python -m pytest -q
```

Exact recorded execution: `evidence/test-results.txt` — exit code `0`, **44 passed, 1 skipped, 0 failed**. The single skip is the Windows symlink-escape test because creating symlinks requires elevated privileges on this host; symlink escape is still checked via realpath confinement for all other traversal tests.
