"""Security-focused tests: path traversal, CSRF, injection safety and upload bounds."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from forensics.cases import create_case
from forensics.security import SecurityError, safe_vault_path, sanitize_filename


@pytest.mark.parametrize("bad", [
    "../outside.txt", "..\\outside.txt", "a/b.txt", "a\\b.txt",
    "/etc/passwd", "C:\\Windows\\win.ini", "..", "CON.txt", "a\x00b.txt",
])
def test_filename_traversal_rejected(bad: str):
    with pytest.raises(SecurityError):
        sanitize_filename(bad)


@pytest.mark.parametrize("relpath", [
    "originals/../../secrets.txt", "originals/..\\..\\secrets.txt",
    "/absolute/path", "originals//file.txt", "originals/./file.txt",
    "C:/Windows/win.ini",
])
def test_vault_path_traversal_rejected(tmp_path, relpath: str):
    with pytest.raises(SecurityError):
        safe_vault_path(tmp_path / "vault", relpath)


def test_vault_symlink_escape_rejected(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    try:
        (vault / "link.txt").symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"Symlink creation requires elevated privilege on this Windows host: {exc}")
    with pytest.raises(SecurityError):
        safe_vault_path(vault, "link.txt")


def test_api_rejects_traversal_filename_and_oversize(client: TestClient, auth_headers, seeded_case):
    inv = auth_headers("inv1")
    content = base64.b64encode(b"synthetic").decode()
    payload = {"case_id": seeded_case, "evidence_id": "EV-SEC-001", "filename": "../../evil.txt",
               "category": "text", "content_b64": content}
    assert client.post("/api/evidence", headers=inv, json=payload).status_code == 422
    payload["filename"] = "safe.txt"
    payload["content_b64"] = base64.b64encode(b"A" * 5000).decode()
    assert client.post("/api/evidence", headers=inv, json=payload).status_code == 400


def test_sql_injection_input_is_parameterized(client: TestClient, auth_headers, seeded_case, db):
    inv = auth_headers("inv1")
    injected = "Case'; DROP TABLE evidence; --"
    r = client.post("/api/cases", headers=inv, json={"case_id": "CASE-SQL-001",
                                                     "title": injected, "lead_investigator": "Lead"})
    assert r.status_code == 201
    assert client.get("/api/cases/CASE-SQL-001", headers=inv).json()["case"]["title"] == injected
    assert db.fetchone("SELECT COUNT(*) AS c FROM evidence")["c"] == 0
    assert client.post("/api/auth/login", json={"username": "admin' OR '1'='1", "password": "x"}).status_code == 401


def test_cookie_csrf_required_for_state_change(client: TestClient, users):
    r = client.post("/login", data={"username": "inv1", "password": "SyntheticTestPass!2026"},
                    follow_redirects=False)
    assert r.status_code == 303
    csrf = client.cookies.get("mirage_csrf")
    # JSON API call authenticated only by cookie requires X-CSRF-Token header.
    assert client.post("/api/cases", json={"case_id": "CASE-CSRF-001", "title": "CSRF",
                                           "lead_investigator": "Lead"}).status_code == 403
    assert client.post("/api/cases", headers={"X-CSRF-Token": csrf},
                       json={"case_id": "CASE-CSRF-001", "title": "CSRF",
                             "lead_investigator": "Lead"}).status_code == 201
