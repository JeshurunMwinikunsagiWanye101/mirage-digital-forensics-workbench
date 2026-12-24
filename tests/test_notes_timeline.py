"""Investigator notes and unified chronological timeline tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from forensics.cases import update_case_status
from forensics.custody import record_transfer
from forensics.db import Database
from forensics.evidence import import_evidence, verify_integrity
from forensics.notes import NoteError, add_note, list_notes
from forensics.reports import build_timeline


def test_notes_validation_and_persistence(db: Database, users, seeded_case):
    inv = users["investigator"]
    with pytest.raises(NoteError):
        add_note(db, case_id=seeded_case, body="no", actor=inv)
    note = add_note(db, case_id=seeded_case, body="Synthetic note with <html> markers", actor=inv)
    assert note["author"] == "inv1" and note["author_role"] == "investigator"
    assert len(list_notes(db, seeded_case)) == 1


def test_timeline_merges_all_event_categories_chronologically(db: Database, users, seeded_case):
    inv = users["investigator"]
    import_evidence(db, case_id=seeded_case, evidence_id="EV-TL-001", filename="tl.log",
                    category="log", source_bytes=b"synthetic\n", actor=inv)
    verify_integrity(db, "EV-TL-001", inv)
    record_transfer(db, case_id=seeded_case, actor=inv, from_custodian="Operator A",
                    to_custodian="Custodian B", reason="Timeline transfer test", evidence_id="EV-TL-001")
    add_note(db, case_id=seeded_case, body="Timeline note entry", actor=inv)
    update_case_status(db, seeded_case, "ACTIVE", actor=inv, reason="Timeline activation")
    timeline = build_timeline(db, seeded_case)
    categories = {e["category"] for e in timeline}
    assert {"CASE_EVENT", "EVIDENCE_ACQUIRED", "INTEGRITY_CHECK", "CUSTODY_TRANSFER",
            "NOTE", "CASE_STATUS_CHANGED"}.issubset(categories)
    timestamps = [e["timestamp"] for e in timeline]
    assert timestamps == sorted(timestamps)
    assert all(t.endswith("Z") for t in timestamps)


def test_notes_api(client: TestClient, auth_headers, seeded_case):
    inv = auth_headers("inv1")
    viewer = auth_headers("view1")
    assert client.post(f"/api/cases/{seeded_case}/notes", headers=viewer,
                       json={"body": "Viewer cannot write notes"}).status_code == 403
    r = client.post(f"/api/cases/{seeded_case}/notes", headers=inv,
                    json={"body": "API synthetic note"})
    assert r.status_code == 201
    assert client.get(f"/api/cases/{seeded_case}/notes", headers=viewer).json()["notes"][0]["body"] == "API synthetic note"
    assert client.post(f"/api/cases/{seeded_case}/notes", headers=inv, json={"body": "x"}).status_code == 422
