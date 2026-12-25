"""Shared pytest fixtures: isolated SQLite DB, vault, users and TestClient."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from forensics.auth import create_user
from forensics.config import Settings
from forensics.db import Database
from forensics.web import create_app

ROOT = Path(__file__).resolve().parents[1]
TEST_PASSWORD = "SyntheticTestPass!2026"


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    base = Settings.from_env(ROOT)
    return replace(
        base,
        db_path=tmp_path / "test.db",
        vault_dir=tmp_path / "evidence_vault",
        reports_dir=tmp_path / "reports",
        samples_dir=ROOT / "samples",
        secret_key="synthetic-test-signing-key-only",
        ephemeral_secret=False,
        max_upload_bytes=4096,
        pbkdf2_iterations=100_000,
    )


@pytest.fixture()
def db(settings: Settings) -> Database:
    database = Database(settings)
    database.init_schema()
    return database


@pytest.fixture()
def users(db: Database) -> dict[str, dict[str, Any]]:
    out = {}
    for username, role in (("admin1", "admin"), ("inv1", "investigator"), ("view1", "viewer")):
        out[role] = create_user(db, username=username, password=TEST_PASSWORD, role=role,
                                display_name=f"Test {role}", actor="fixture", actor_role="system")
    return out


@pytest.fixture()
def app(settings: Settings):
    return create_app(settings)


@pytest.fixture()
def client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture()
def auth_headers(client: TestClient, users: dict[str, dict[str, Any]]) -> Callable[[str], dict[str, str]]:
    def _get(username: str) -> dict[str, str]:
        r = client.post("/api/auth/login", json={"username": username, "password": TEST_PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _get


@pytest.fixture()
def seeded_case(db: Database, users: dict[str, dict[str, Any]]) -> str:
    from forensics.cases import create_case
    create_case(db, case_id="CASE-TEST-001", title="Synthetic forensic test case",
                description="Fabricated test scenario", lead_investigator="Test Lead",
                actor=users["investigator"])
    return "CASE-TEST-001"
