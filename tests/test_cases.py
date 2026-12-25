"""Case lifecycle and status state machine tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from forensics.cases import (
    CaseError,
    create_case,
    get_case,
    list_cases,
    update_case_details,
    update_case_status,
)
from forensics.db import Database


def test_case_create_and_valid_transitions(db: Database, users):
    inv = users["investigator"]
    case = create_case(db, case_id="CASE-LIFE-001", title="Lifecycle case",
                       description="Synthetic", lead_investigator="Lead", actor=inv)
    assert case["status"] == "OPEN"
    assert case["created_at"].endswith("Z") and case["updated_at"].endswith("Z")
    with pytest.raises(CaseError):
        create_case(db, case_id="CASE-LIFE-001", title="Duplicate", lead_investigator="Lead", actor=inv)
    with pytest.raises(CaseError):
        create_case(db, case_id="BAD-ID", title="Bad", lead_investigator="Lead", actor=inv)
    active = update_case_status(db, "CASE-LIFE-001", "ACTIVE", actor=inv, reason="start")
    assert active["status"] == "ACTIVE"
    closed = update_case_status(db, "CASE-LIFE-001", "CLOSED", actor=inv)
    assert closed["status"] == "CLOSED"
    with pytest.raises(CaseError):
        update_case_status(db, "CASE-LIFE-001", "ACTIVE", actor=inv)
    assert db.fetchone("SELECT COUNT(*) AS c FROM audit_log WHERE action = 'CASE_STATUS_TRANSITION_DENIED'")["c"] == 1


def test_illegal_transition_open_to_open_and_metadata_lock(db: Database, users):
    inv = users["investigator"]
    create_case(db, case_id="CASE-LIFE-002", title="Metadata case", lead_investigator="Lead", actor=inv)
    with pytest.raises(CaseError):
        update_case_status(db, "CASE-LIFE-002", "OPEN", actor=inv)
    updated = update_case_details(db, "CASE-LIFE-002", actor=inv, title="Updated title")
    assert updated["title"] == "Updated title"
    update_case_status(db, "CASE-LIFE-002", "CLOSED", actor=inv)
    with pytest.raises(CaseError):
        update_case_details(db, "CASE-LIFE-002", actor=inv, title="Should fail")
    assert get_case(db, "CASE-LIFE-002")["title"] == "Updated title"
    assert len(list_cases(db)) == 1


def test_case_api_transitions(client: TestClient, auth_headers):
    inv = auth_headers("inv1")
    r = client.post("/api/cases", json={"case_id": "CASE-API-001", "title": "API case",
                                        "lead_investigator": "Lead"}, headers=inv)
    assert r.status_code == 201
    assert client.post("/api/cases/CASE-API-001/status", json={"status": "ACTIVE"}, headers=inv).status_code == 200
    assert client.post("/api/cases/CASE-API-001/status", json={"status": "OPEN"}, headers=inv).status_code == 400
    assert client.patch("/api/cases/CASE-API-001", json={"description": "Updated"}, headers=inv).status_code == 200
    assert client.get("/api/cases/CASE-API-001").status_code == 401
    assert client.get("/api/cases/CASE-API-001", headers=inv).json()["case"]["description"] == "Updated"
