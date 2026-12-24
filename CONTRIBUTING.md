# Contributing — Mirage Digital Forensics Workbench

Thank you for helping improve this educational forensic integrity workbench.

## Scope & Ethics

- **Synthetic data only.** Do not commit real evidence, private data, real credentials, real malware, or third-party telemetry. Sample files must be fabricated and clearly marked.
- **Authorized local use only.** This project does not perform exploitation, scanning, stealth, or evasion.

## Development Workflow

1. Fork and create a feature branch from `main`.
2. Install dependencies: `python -m pip install -r requirements.txt`.
3. Make modular changes inside `src/forensics/` and add corresponding tests under `tests/`.
4. Run `python -m pytest -q` and `python scripts/run_demo.py` before proposing changes.
5. Update `docs/` when behaviour, schema or security controls change.
6. Keep commits focused and descriptive (e.g. `feat(custody): enforce append-only trigger`).

## Coding Standards

- Python 3.11 with type hints where helpful; parameterized SQL only; UTC ISO-8601 timestamps.
- Never log passwords, session tokens, or file contents.
- Preserve immutability guarantees: no UPDATE/DELETE routes or triggers on `evidence`, `custody_events`, or `audit_log`.
- Escape all user-sourced data in templates and generated HTML.
- Keep file writes confined to `evidence_vault` via `safe_vault_path()` and bounded by `FORENSICS_MAX_UPLOAD_BYTES`.

## Security Reporting

Report suspected vulnerabilities privately to the repository owner rather than opening a public issue with exploit details.
