"""Evidence acquisition, working copies, SHA-256 verification and immutability."""

from __future__ import annotations

import base64
import sqlite3

import pytest
from fastapi.testclient import TestClient

from forensics.db import Database
from forensics.evidence import (
    EvidenceError,
    create_working_copy,
    get_evidence,
    import_evidence,
    latest_integrity,
    list_evidence,
    read_evidence_bytes,
    safe_vault_path,
    verify_integrity,
)


def _acquire(db: Database, actor, evidence_id="EV-0001", content=b"Synthetic evidence content\n"):
    return import_evidence(
        db, case_id="CASE-TEST-001", evidence_id=evidence_id, filename="sample.log",
        category="log", source_bytes=content, actor=actor,
        source_description="Synthetic", acquisition_notes="Test acquisition",
    )


def test_original_and_working_copy_integrity_intact_then_tampered(db: Database, users, seeded_case):
    inv = users["investigator"]
    original = _acquire(db, inv)
    assert original["kind"] == "ORIGINAL"
    assert original["vault_relpath"].startswith("originals/")
    assert verify_integrity(db, "EV-0001", inv)["last_check"]["result"] == "INTACT"

    working = create_working_copy(db, evidence_id="EV-0001", actor=inv, new_evidence_id="EV-W001")
    assert working["kind"] == "WORKING"
    assert working["parent_evidence_id"] == "EV-0001"
    assert working["sha256"] == original["sha256"]
    assert working["vault_relpath"].startswith("working/")
    assert verify_integrity(db, "EV-W001", inv)["last_check"]["result"] == "INTACT"

    # Tamper ONLY the working copy on disk.
    path = safe_vault_path(db.settings.vault_dir, working["vault_relpath"])
    with path.open("ab") as fh:
        fh.write(b"TAMPERED WORKING COPY\n")
    tampered = verify_integrity(db, "EV-W001", inv, notes="Synthetic tamper demonstration")
    assert tampered["last_check"]["result"] == "TAMPERED"
    assert tampered["last_check"]["expected_sha256"] == original["sha256"]
    assert tampered["last_check"]["observed_sha256"] != original["sha256"]
    assert verify_integrity(db, "EV-0001", inv)["last_check"]["result"] == "INTACT"
    assert latest_integrity(db, "EV-W001")["result"] == "TAMPERED"

    data, item = read_evidence_bytes(db, "EV-0001", actor=inv)
    assert data == b"Synthetic evidence content\n" and item["kind"] == "ORIGINAL"
    access_types = {r["access_type"] for r in db.fetchall("SELECT access_type FROM evidence_access")}
    assert {"VIEW", "DOWNLOAD", "HASH_CHECK", "METADATA"}.issubset(access_types)


def test_missing_file_reports_missing(db: Database, users, seeded_case):
    inv = users["investigator"]
    item = _acquire(db, inv)
    safe_vault_path(db.settings.vault_dir, item["vault_relpath"]).unlink()
    assert verify_integrity(db, "EV-0001", inv)["last_check"]["result"] == "MISSING"


def test_original_immutability_at_api_and_sqlite_layer(db: Database, users, seeded_case):
    inv = users["investigator"]
    _acquire(db, inv)
    with db.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE evidence SET sha256 = ? WHERE id = 'EV-0001'", ("0" * 64,))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("DELETE FROM evidence WHERE id = 'EV-0001'")
    assert get_evidence(db, "EV-0001", log_view=False)["sha256"] != "0" * 64


def test_bounded_upload_size_and_invalid_category(db: Database, users, seeded_case):
    inv = users["investigator"]
    with pytest.raises(EvidenceError, match="maximum upload size"):
        _acquire(db, inv, "EV-BIG", b"A" * 5000)
    with pytest.raises(EvidenceError, match="Category"):
        import_evidence(db, case_id="CASE-TEST-001", evidence_id="EV-CAT", filename="a.txt",
                        category="invalid", source_bytes=b"abc", actor=inv)
    with pytest.raises(EvidenceError, match="Working copies may only be created from ORIGINAL"):
        _acquire(db, inv, "EV-DUP")
        working = create_working_copy(db, evidence_id="EV-DUP", actor=inv, new_evidence_id="EV-W002")
        create_working_copy(db, evidence_id=working["id"], actor=inv, new_evidence_id="EV-W003")


def test_evidence_api_import_verify_and_mutation_denied(client: TestClient, auth_headers, seeded_case):
    inv = auth_headers("inv1")
    content = b"SYNTHETIC API EVIDENCE\n"
    r = client.post("/api/evidence", headers=inv, json={
        "case_id": seeded_case, "evidence_id": "EV-API-001", "filename": "api_sample.log",
        "category": "log", "content_b64": base64.b64encode(content).decode(),
    })
    assert r.status_code == 201, r.text
    assert r.json()["kind"] == "ORIGINAL"
    assert client.post("/api/evidence/EV-API-001/verify", headers=inv, json={}).json()["last_check"]["result"] == "INTACT"
    wc = client.post("/api/evidence/EV-API-001/working-copy", headers=inv,
                     json={"new_evidence_id": "EV-WAPI-001"})
    assert wc.status_code == 201 and wc.json()["parent_evidence_id"] == "EV-API-001"
    assert client.patch("/api/evidence/EV-API-001", headers=inv, json={"sha256": "0" * 64}).status_code == 403
    assert len(list_evidence(client.app.state.db, seeded_case)) == 2
