"""Authentication, password hashing, signed tokens and RBAC tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from forensics.auth import authenticate, create_user, issue_session, resolve_token
from forensics.db import Database
from forensics.security import SessionManager, hash_password, verify_password

TEST_PASSWORD = "SyntheticTestPass!2026"


def test_password_hashing_is_salted_and_verifiable():
    h1 = hash_password(TEST_PASSWORD, 100_000)
    h2 = hash_password(TEST_PASSWORD, 100_000)
    assert h1 != h2, "salts must be unique"
    assert h1.startswith("pbkdf2_sha256$100000$")
    assert verify_password(TEST_PASSWORD, h1)
    assert not verify_password("WrongPassword!2026", h1)
    assert not verify_password(TEST_PASSWORD, "not-a-valid-hash")


def test_short_password_rejected(db: Database):
    with pytest.raises(ValueError):
        create_user(db, username="weakuser", password="short", role="viewer")


def test_authenticate_rejects_bad_user_and_password(db: Database, users):
    assert authenticate(db, "inv1", TEST_PASSWORD)["role"] == "investigator"
    assert authenticate(db, "inv1", "WrongPassword!2026") is None
    assert authenticate(db, "nobody", TEST_PASSWORD) is None


def test_signed_session_tampering_and_expiry(db: Database, users):
    manager = SessionManager("synthetic-session-secret", 300)
    token, csrf = issue_session(manager, users["admin"])
    resolved = resolve_token(db, manager, token)
    assert resolved is not None and resolved[0]["username"] == "admin1"
    assert resolved[1]["csrf"] == csrf
    assert resolve_token(db, manager, token[:-4] + "AAAA") is None
    expired = SessionManager("synthetic-session-secret", -10)
    assert expired.verify(token) is None


def test_api_rbac_enforcement(client: TestClient, auth_headers):
    viewer = auth_headers("view1")
    investigator = auth_headers("inv1")
    admin = auth_headers("admin1")
    body = {"case_id": "CASE-RBAC-001", "title": "RBAC test case", "lead_investigator": "Lead"}
    assert client.post("/api/cases", json=body, headers=viewer).status_code == 403
    assert client.post("/api/cases", json=body, headers=investigator).status_code == 201
    assert client.get("/api/audit", headers=viewer).status_code == 403
    assert client.get("/api/audit", headers=investigator).status_code == 403
    assert client.get("/api/audit", headers=admin).status_code == 200
    assert client.get("/api/users", headers=viewer).status_code == 403
    assert client.get("/api/users", headers=admin).status_code == 200
    assert client.post("/api/auth/login", json={"username": "inv1", "password": TEST_PASSWORD}).status_code == 200


def test_ui_rbac_hides_and_enforces(client: TestClient, auth_headers):
    viewer = auth_headers("view1")
    # UI routes use cookies; log in via web form to obtain session + CSRF.
    r = client.post("/login", data={"username": "view1", "password": TEST_PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    csrf = client.cookies.get("mirage_csrf")
    assert csrf
    page = client.get("/cases/new")
    assert page.status_code == 403
    assert "Insufficient permissions" in page.text
    assert client.post("/cases/new", data={"csrf_token": csrf, "case_id": "CASE-NOPE",
                                           "title": "Denied", "lead_investigator": "X"}).status_code == 403
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    r = client.post("/login", data={"username": "inv1", "password": TEST_PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/cases/new").status_code == 200


def test_audit_records_every_action(client: TestClient, auth_headers):
    inv = auth_headers("inv1")
    admin = auth_headers("admin1")
    client.post("/api/auth/login", json={"username": "inv1", "password": "WrongPassword!2026"})
    client.post("/api/cases", json={"case_id": "CASE-AUDIT-001", "title": "Audit test",
                                    "lead_investigator": "Lead"}, headers=inv)
    audit = client.get("/api/audit", headers=admin).json()["audit"]
    actions = {row["action"] for row in audit}
    assert {"LOGIN_FAILED", "LOGIN_SUCCESS", "CASE_CREATED"}.issubset(actions)
    for row in audit:
        assert row["actor"] and row["actor_role"] and row["timestamp"].endswith("Z")
