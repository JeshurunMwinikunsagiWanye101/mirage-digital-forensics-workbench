"""Append-only chain of custody tests."""

from __future__ import annotations

import sqlite3

import pytest
from fastapi.testclient import TestClient

from forensics.custody import CustodyError, list_custody, record_transfer
from forensics.db import Database


def test_custody_append_only_and_db_triggers(db: Database, users, seeded_case):
    inv = users["investigator"]
    first = record_transfer(db, case_id=seeded_case, actor=inv, from_custodian="Operator A",
                            to_custodian="Custodian B", reason="Initial handover")
    second = record_transfer(db, case_id=seeded_case, actor=inv, evidence_id=None,
                             from_custodian="Custodian B", to_custodian="Lead C",
                             reason="Case-level review")
    events = list_custody(db, seeded_case)
    assert [e["id"] for e in events] == [first["id"], second["id"]]
    assert events[0]["event_time"].endswith("Z")
    with db.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE custody_events SET reason = 'altered' WHERE id = ?", (first["id"],))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM custody_events WHERE id = ?", (first["id"],))


def test_custody_validation(db: Database, users, seeded_case):
    inv = users["investigator"]
    with pytest.raises(CustodyError):
        record_transfer(db, case_id=seeded_case, actor=inv, from_custodian="A",
                        to_custodian="B", reason="x")
    with pytest.raises(CustodyError):
        record_transfer(db, case_id=seeded_case, actor=inv, from_custodian="A",
                        to_custodian="B", reason="valid reason", evidence_id="EV-MISSING")


def test_custody_api_no_update_or_delete(client: TestClient, auth_headers, seeded_case):
    inv = auth_headers("inv1")
    body = {"case_id": seeded_case, "from_custodian": "Operator A",
            "to_custodian": "Custodian B", "reason": "API handover"}
    r = client.post(f"/api/cases/{seeded_case}/custody", headers=inv, json=body)
    assert r.status_code == 201 and r.json()["actor"] == "inv1"
    # No update/delete routes exist at all (404 rather than 405).
    assert client.put(f"/api/custody/{r.json()['id']}", headers=inv, json={}).status_code == 404
    assert client.delete(f"/api/custody/{r.json()['id']}", headers=inv).status_code == 404
    assert client.get(f"/api/cases/{seeded_case}/custody", headers=inv).json()["custody"][0]["reason"] == "API handover"
