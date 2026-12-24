"""End-to-end API + HTML UI integration via FastAPI TestClient."""

from __future__ import annotations

import base64

from fastapi.testclient import TestClient

PASSWORD = "SyntheticTestPass!2026"


def test_full_investigation_workflow_via_api(client: TestClient, auth_headers):
    inv, viewer, admin = auth_headers("inv1"), auth_headers("view1"), auth_headers("admin1")
    assert client.get("/api/health").json()["status"] == "ok"

    r = client.post("/api/cases", headers=inv, json={
        "case_id": "CASE-E2E-001", "title": "End-to-end synthetic case",
        "description": "Full workflow", "lead_investigator": "Test Lead",
    })
    assert r.status_code == 201
    assert client.post("/api/cases/CASE-E2E-001/status", headers=inv,
                       json={"status": "ACTIVE", "reason": "Begin"}).status_code == 200

    content = b"SYNTHETIC E2E EVIDENCE\n"
    r = client.post("/api/evidence", headers=inv, json={
        "case_id": "CASE-E2E-001", "evidence_id": "EV-E2E-001", "filename": "e2e.log",
        "category": "log", "content_b64": base64.b64encode(content).decode(),
    })
    assert r.status_code == 201
    assert client.post("/api/evidence/EV-E2E-001/verify", headers=inv, json={}).json()["last_check"]["result"] == "INTACT"
    wc = client.post("/api/evidence/EV-E2E-001/working-copy", headers=inv,
                     json={"new_evidence_id": "EV-WE2E-001"}).json()
    assert wc["kind"] == "WORKING"

    # Tamper working copy on disk through the app's own vault config.
    path = client.app.state.settings.vault_dir / wc["vault_relpath"]
    with path.open("ab") as fh:
        fh.write(b"E2E TAMPER\n")
    assert client.post("/api/evidence/EV-WE2E-001/verify", headers=inv, json={}).json()["last_check"]["result"] == "TAMPERED"
    assert client.post("/api/evidence/EV-E2E-001/verify", headers=viewer, json={}).status_code == 403

    r = client.post("/api/cases/CASE-E2E-001/custody", headers=inv, json={
        "case_id": "CASE-E2E-001", "evidence_id": "EV-E2E-001",
        "from_custodian": "Operator", "to_custodian": "Custodian", "reason": "E2E transfer",
    })
    assert r.status_code == 201
    assert client.post("/api/cases/CASE-E2E-001/notes", headers=inv,
                       json={"body": "E2E note"}).status_code == 201
    timeline = client.get("/api/cases/CASE-E2E-001/timeline", headers=viewer).json()["timeline"]
    assert {e["category"] for e in timeline} >= {"CASE_EVENT", "EVIDENCE_ACQUIRED", "INTEGRITY_CHECK",
                                                 "CUSTODY_TRANSFER", "NOTE", "CASE_STATUS_CHANGED"}
    report = client.get("/api/cases/CASE-E2E-001/report", headers=viewer).json()
    assert report["summary"]["tampered_count"] == 1
    assert report["summary"]["custody_events"] == 1
    assert client.post("/api/cases/CASE-E2E-001/status", headers=admin,
                       json={"status": "CLOSED", "reason": "E2E complete"}).status_code == 200


def test_html_ui_routes_render_live_data(client: TestClient, auth_headers):
    inv = auth_headers("inv1")
    client.post("/api/cases", headers=inv, json={"case_id": "CASE-UI-001",
                                                 "title": "UI live data case", "lead_investigator": "Lead"})
    assert client.get("/cases", follow_redirects=False).status_code == 303
    r = client.post("/login", data={"username": "inv1", "password": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    csrf = client.cookies.get("mirage_csrf")
    assert csrf
    assert "UI live data case" in client.get("/cases").text
    assert "CASE-UI-001" in client.get("/cases/CASE-UI-001").text
    assert client.get("/cases/CASE-UI-001/custody").status_code == 200
    assert client.get("/cases/CASE-UI-001/timeline").status_code == 200
    assert client.get("/cases/CASE-UI-001/report").status_code == 200
    assert client.get("/evidence").status_code == 200
    assert client.get("/reports/CASE-UI-001.md").status_code == 200
    assert client.get("/reports/CASE-UI-001.html").status_code == 200
    assert client.get("/reports/CASE-UI-001.json").status_code == 200
    r = client.post("/cases/CASE-UI-001/notes", data={"csrf_token": csrf, "body": "UI note"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert "UI note" in client.get("/cases/CASE-UI-001").text
    assert client.get("/nonexistent-page").status_code == 404
