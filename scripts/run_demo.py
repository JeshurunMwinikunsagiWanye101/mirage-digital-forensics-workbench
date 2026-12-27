"""Reproducible synthetic demonstration for CASE-TRAINING-001.

Run from the repository root:
    python scripts/run_demo.py

Creates an isolated temporary SQLite DB and evidence vault, executes the full
chain-of-custody workflow using the real application modules, verifies HTML UI
routes with FastAPI TestClient, and writes real transcripts/reports to evidence/.

All data is fabricated training material. No real private data or malware is used.
"""

from __future__ import annotations

import os
import secrets
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient

from forensics.auth import authenticate, create_user
from forensics.cases import CaseError, create_case, list_cases, update_case_status
from forensics.config import Settings
from forensics.custody import list_custody, record_transfer
from forensics.db import Database, utc_now
from forensics.evidence import (
    create_working_copy,
    import_evidence_from_sample,
    list_access_history,
    list_evidence,
    safe_vault_path,
    verify_integrity,
)
from forensics.notes import add_note, list_notes
from forensics.reports import build_report_data, generate_report
from forensics.web import create_app

CASE_ID = "CASE-TRAINING-001"
EVIDENCE_DIR = ROOT / "evidence"
SAMPLES = ROOT / "samples"


class Transcript:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def log(self, text: str = "") -> None:
        self.lines.append(text)
        print(text)

    def step(self, number: int, title: str) -> None:
        self.log("")
        self.log(f"[{number:02d}] {title}")
        self.log("-" * 72)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")




def _require(condition: bool, detail: object = "demo check failed") -> None:
    """Fail the demo loudly (works under `python -O`, unlike bare assert)."""
    if not condition:
        raise SystemExit(f"Demo check failed: {detail}")


_DEMO_PASSWORDS = {
    "admin": os.environ.get("MIRAGE_DEMO_ADMIN_PASSWORD", "MirageAdmin!2026"),
    "analyst": os.environ.get("MIRAGE_DEMO_ANALYST_PASSWORD", "MirageAnalyst!2026"),
    "viewer": os.environ.get("MIRAGE_DEMO_VIEWER_PASSWORD", "MirageViewer!2026"),
}

def main() -> int:
    t = Transcript()
    t.log("=" * 72)
    t.log("MIRAGE DIGITAL FORENSICS INVESTIGATION WORKBENCH - SYNTHETIC DEMO")
    t.log("Identity: Mirage | Cybersecurity Analyst | SOC Operations | Digital Forensics")
    t.log("Student at UMaT, Ghana; awaiting NextPath Ghana certificate (not awarded).")
    t.log("All artefacts are fabricated training data. No real private data or malware.")
    t.log("=" * 72)
    t.log(f"Demo run UTC: {utc_now()}")

    demo_password = os.environ.get("FORENSICS_DEMO_PASSWORD") or secrets.token_urlsafe(16)
    t.log(f"Synthetic ephemeral demo password (not a real secret): {demo_password}")

    with tempfile.TemporaryDirectory(prefix="mirage-p03-demo-") as tmp:
        tmp_path = Path(tmp)
        cfg = replace(
            Settings.from_env(ROOT),
            db_path=tmp_path / "demo.db",
            vault_dir=tmp_path / "evidence_vault",
            reports_dir=tmp_path / "reports",
            secret_key=secrets.token_urlsafe(48),
            ephemeral_secret=False,
            pbkdf2_iterations=150_000,
        )
        db = Database(cfg)
        app = create_app(cfg)
        client = TestClient(app)

        t.step(1, "Initialise SQLite schema and local RBAC accounts")
        db.init_schema()
        accounts = {}
        for username, role, display in (
            ("demo_admin", "admin", "Demo Administrator"),
            ("demo_investigator", "investigator", "Lead Investigator"),
            ("demo_viewer", "viewer", "Read-only Reviewer"),
        ):
            accounts[username] = create_user(
                db, username=username, password=demo_password, role=role,
                display_name=display, actor="demo-setup", actor_role="system",
            )
            t.log(f"  created user={username} role={role} hash=pbkdf2_sha256 (salted)")
        admin = authenticate(db, "demo_admin", demo_password)
        investigator = authenticate(db, "demo_investigator", demo_password)
        viewer = authenticate(db, "demo_viewer", demo_password)
        _require(admin and investigator and viewer, "demo check failed")
        t.log("  password authentication verified for all three roles")

        t.step(2, "Create forensic case and enforce status transition OPEN -> ACTIVE")
        create_case(db, case_id=CASE_ID, title="Training-lab suspicious login investigation",
                    description="Fabricated SSH and HTTP training telemetry for chain-of-custody demonstration.",
                    lead_investigator="Lead Investigator", actor=investigator)
        t.log(f"  case={CASE_ID} status=OPEN lead=Lead Investigator")
        update_case_status(db, CASE_ID, "ACTIVE", actor=investigator, reason="Evidence acquisition begins")
        t.log(f"  transition OPEN -> ACTIVE -> {list_cases(db)[0]['status']}")
        try:
            update_case_status(db, CASE_ID, "ACTIVE", actor=investigator, reason="duplicate transition")
        except CaseError as exc:
            t.log(f"  denied illegal transition ACTIVE -> ACTIVE: {exc}")

        t.step(3, "Acquire four synthetic ORIGINAL evidence files (read-only reference)")
        sample_specs = [
            ("EV-0001", "auth_training.log", "log", "Fabricated SSH auth log from lab-host-01.training.local"),
            ("EV-0002", "endpoint_inventory.csv", "csv", "Fabricated endpoint inventory for asset correlation"),
            ("EV-0003", "analyst_seed_notes.txt", "text", "Fabricated intake notes for the training lab"),
            ("EV-0004", "web_access_training.log", "log", "Fabricated HTTP access log from lab-web-02.training.local"),
        ]
        for ev_id, fname, category, desc in sample_specs:
            item = import_evidence_from_sample(
                db, case_id=CASE_ID, evidence_id=ev_id, sample_path=SAMPLES / fname,
                category=category, actor=investigator, source_description=desc,
                acquisition_notes="Synthetic training acquisition; original stored read-only",
            )
            t.log(f"  {ev_id} ORIGINAL {fname:26} bytes={item['size_bytes']:4} sha256={item['sha256'][:24]}...")

        t.step(4, "Verify SHA-256 integrity of all ORIGINAL evidence")
        for ev_id, *_ in sample_specs:
            res = verify_integrity(db, ev_id, actor=investigator)
            t.log(f"  {ev_id}: {res['last_check']['result']} (checked by {res['last_check']['actor']})")

        t.step(5, "Create WORKING copy of EV-0001 and verify it is intact")
        working = create_working_copy(db, evidence_id="EV-0001", actor=investigator,
                                      new_evidence_id="EV-W0001",
                                      examination_notes="Working copy for safe examination and tamper test")
        t.log(f"  {working['id']} WORKING parent={working['parent_evidence_id']} "
              f"sha256={working['sha256'][:24]}... path={working['vault_relpath']}")
        res = verify_integrity(db, working["id"], actor=investigator)
        t.log(f"  {working['id']}: {res['last_check']['result']}")

        t.step(6, "Append chain-of-custody transfers (no update/delete endpoints)")
        for ev_id, frm, to, reason in (
            ("EV-0001", "lab-operator", "evidence-custodian", "Sealed original transferred to simulated vault custodian"),
            ("EV-W0001", "evidence-custodian", "lead-investigator", "Working copy issued for examination"),
            (None, "lead-investigator", "review-board", "Case-level finding summary handed to training review board"),
        ):
            ev = record_transfer(db, case_id=CASE_ID, evidence_id=ev_id, actor=investigator,
                                 from_custodian=frm, to_custodian=to, reason=reason)
            t.log(f"  custody #{ev['id']} {ev['evidence_id'] or 'CASE'}: {frm} -> {to} ({reason})")

        t.step(7, "Add investigator notes")
        note1 = add_note(db, case_id=CASE_ID, actor=investigator,
                         body="Synthetic failed SSH attempts originate from RFC 5737 documentation range 198.51.100.77; no real host involved.")
        note2 = add_note(db, case_id=CASE_ID, actor=admin,
                         body="Review confirms originals acquired read-only; working copy created before examination.")
        t.log(f"  note #{note1['id']} by {note1['author']}: {note1['body'][:80]}...")
        t.log(f"  note #{note2['id']} by {note2['author']}: {note2['body'][:80]}...")

        t.step(8, "Log evidence access (view / download)")
        client.post("/api/auth/login", json={"username": "demo_investigator", "password": demo_password})
        token = client.post("/api/auth/login", json={"username": "demo_investigator", "password": demo_password}).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        r = client.get("/api/evidence/EV-0001", headers=headers)
        t.log(f"  API GET /api/evidence/EV-0001 -> {r.status_code} (VIEW logged)")
        r = client.get("/api/evidence/EV-0001/download", headers=headers)
        t.log(f"  API GET /api/evidence/EV-0001/download -> {r.status_code} bytes={len(r.content)} (DOWNLOAD logged)")

        t.step(9, "Tamper ONLY the WORKING copy on disk to demonstrate SHA-256 detection")
        working_path = safe_vault_path(cfg.vault_dir, working["vault_relpath"])
        with working_path.open("ab") as fh:
            fh.write(b"\n# SYNTHETIC DEMO TAMPER MARKER - WORKING COPY ONLY\n")
        t.log(f"  appended synthetic tamper marker to {working['vault_relpath']}")
        original_res = verify_integrity(db, "EV-0001", actor=investigator)
        working_res = verify_integrity(db, "EV-W0001", actor=investigator,
                                       notes="Unauthorised modification of working copy detected")
        t.log(f"  ORIGINAL EV-0001 -> {original_res['last_check']['result']}")
        t.log(f"  WORKING  EV-W0001 -> {working_res['last_check']['result']} "
              f"(expected {working_res['last_check']['expected_sha256'][:16]}... "
              f"observed {working_res['last_check']['observed_sha256'][:16]}...)")
        _require(original_res["last_check"]["result"] == "INTACT", "demo check failed")
        _require(working_res["last_check"]["result"] == "TAMPERED", "demo check failed")

        t.step(10, "Attempt to mutate evidence record via API: denied and audited")
        r = client.patch("/api/evidence/EV-0001", headers=headers, json={"sha256": "0" * 64})
        denied = db.fetchone("SELECT * FROM audit_log WHERE action = 'EVIDENCE_MODIFICATION_DENIED' ORDER BY id DESC LIMIT 1")
        t.log(f"  PATCH /api/evidence/EV-0001 -> {r.status_code}: {r.json().get('detail')}")
        t.log(f"  audit record: action={denied['action']} actor={denied['actor']} target={denied['target_id']}")

        t.step(11, "Close case and verify terminal status enforcement")
        update_case_status(db, CASE_ID, "CLOSED", actor=admin, reason="Training scenario concluded")
        try:
            update_case_status(db, CASE_ID, "ACTIVE", actor=admin, reason="reopen attempt")
        except CaseError as exc:
            t.log(f"  denied reopen CLOSED -> ACTIVE: {exc}")

        t.step(12, "Generate final case report (Markdown + HTML + JSON) from live SQLite data")
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        generated = generate_report(db, CASE_ID, actor=admin, output_dir=EVIDENCE_DIR)
        for fmt, path in generated["files"].items():
            src = Path(path)
            dst = EVIDENCE_DIR / f"sample-case-report.{fmt}"
            dst.write_bytes(src.read_bytes())
            if src.resolve() != dst.resolve():
                src.unlink(missing_ok=True)
            t.log(f"  {fmt.upper()} report written: evidence/{dst.name} ({dst.stat().st_size} bytes)")
        data = generated["data"]
        t.log(f"  report summary: {data['summary']}")
        for conclusion in data["conclusions"]:
            t.log(f"  conclusion: {conclusion}")

        t.step(13, "Verify server-rendered HTML UI routes with TestClient")
        ui_checks: list[str] = []
        def ui_check(label: str, resp, expect: int) -> None:
            ok = resp.status_code == expect
            ui_checks.append(f"{'PASS' if ok else 'FAIL'} | {label} | expected={expect} actual={resp.status_code}")
            t.log(f"  {'PASS' if ok else 'FAIL'} {label}: HTTP {resp.status_code} (expected {expect})")
            if not ok:
                raise AssertionError(f"UI check failed: {label} -> {resp.status_code}")

        anon = TestClient(app)
        ui_check("unauthenticated GET /cases redirects", anon.get("/cases", follow_redirects=False), 303)
        ui_check("GET /login", anon.get("/login"), 200)
        ui_check("GET /api/health", anon.get("/api/health"), 200)
        ui_check("POST /api/auth/login", anon.post("/api/auth/login", json={"username": "demo_viewer", "password": demo_password}), 200)
        viewer_token = anon.post("/api/auth/login", json={"username": "demo_viewer", "password": demo_password}).json()["access_token"]
        ui_check("viewer GET /api/audit forbidden", anon.get("/api/audit", headers={"Authorization": f"Bearer {viewer_token}"}), 403)
        ui_check("viewer POST verify forbidden", anon.post("/api/evidence/EV-0001/verify", headers={"Authorization": f"Bearer {viewer_token}"}, json={}), 403)

        web = TestClient(app)
        r = web.post("/login", data={"username": "demo_admin", "password": demo_password}, follow_redirects=False)
        ui_check("POST /login (web session)", r, 303)
        csrf = web.cookies.get("mirage_csrf")
        _require(csrf, "demo check failed")
        for label, path in (
            ("GET /cases", "/cases"),
            ("GET /cases/new", "/cases/new"),
            (f"GET /cases/{CASE_ID}", f"/cases/{CASE_ID}"),
            (f"GET /cases/{CASE_ID}/custody", f"/cases/{CASE_ID}/custody"),
            (f"GET /cases/{CASE_ID}/timeline", f"/cases/{CASE_ID}/timeline"),
            (f"GET /cases/{CASE_ID}/report", f"/cases/{CASE_ID}/report"),
            ("GET /evidence", "/evidence"),
            ("GET /evidence/new", "/evidence/new"),
            ("GET /evidence/EV-0001", "/evidence/EV-0001"),
            ("GET /evidence/EV-W0001", "/evidence/EV-W0001"),
            (f"GET /reports/{CASE_ID}.md", f"/reports/{CASE_ID}.md"),
            (f"GET /reports/{CASE_ID}.html", f"/reports/{CASE_ID}.html"),
            (f"GET /reports/{CASE_ID}.json", f"/reports/{CASE_ID}.json"),
        ):
            ui_check(label, web.get(path), 200)
        ui_check("POST /evidence/EV-0001/verify (CSRF form)",
                 web.post("/evidence/EV-0001/verify", data={"csrf_token": csrf}, follow_redirects=False), 303)
        ui_check("POST /evidence/EV-0001/verify without CSRF rejected",
                 web.post("/evidence/EV-0001/verify", data={}, follow_redirects=False), 403)
        ui_check("POST /logout", web.post("/logout", data={"csrf_token": csrf}, follow_redirects=False), 303)
        ui_check("GET /cases after logout redirects", web.get("/cases", follow_redirects=False), 303)

        (EVIDENCE_DIR / "ui-route-checks.txt").write_text(
            "Mirage Digital Forensics Workbench - UI route verification via FastAPI TestClient\n"
            f"UTC: {utc_now()}\n"
            f"Checks: {len(ui_checks)} | Passed: {sum(1 for c in ui_checks if c.startswith('PASS'))}\n\n"
            + "\n".join(ui_checks) + "\n", encoding="utf-8")

        t.step(14, "Final database counts")
        t.log(f"  cases={len(list_cases(db))} evidence={len(list_evidence(db, CASE_ID))} "
              f"custody={len(list_custody(db, CASE_ID))} notes={len(list_notes(db, CASE_ID))} "
              f"access_events={len(list_access_history(db, CASE_ID))} "
              f"timeline_events={len(build_report_data(db, CASE_ID)['timeline'])}")
        t.log("")
        t.log("DEMO COMPLETE - synthetic training workflow executed successfully.")
        t.write(EVIDENCE_DIR / "demo-transcript.txt")
        print(f"\nTranscript saved: {EVIDENCE_DIR / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
