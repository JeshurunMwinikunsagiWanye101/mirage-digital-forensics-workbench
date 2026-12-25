"""Report content, escaping and download tests."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from forensics.custody import record_transfer
from forensics.db import Database
from forensics.evidence import create_working_copy, import_evidence, verify_integrity
from forensics.notes import add_note
from forensics.reports import (
    build_report_data,
    generate_report,
    render_html,
    render_json,
    render_markdown,
)


def _populate(db: Database, inv):
    import_evidence(db, case_id="CASE-TEST-001", evidence_id="EV-RPT-001", filename="rep.log",
                    category="log", source_bytes=b"synthetic report line\n", actor=inv)
    verify_integrity(db, "EV-RPT-001", inv)
    wc = create_working_copy(db, evidence_id="EV-RPT-001", actor=inv, new_evidence_id="EV-WRPT-001")
    path = db.settings.vault_dir / wc["vault_relpath"]
    with path.open("ab") as fh:
        fh.write(b"tamper\n")
    assert verify_integrity(db, "EV-WRPT-001", inv)["last_check"]["result"] == "TAMPERED"
    record_transfer(db, case_id="CASE-TEST-001", evidence_id="EV-RPT-001", actor=inv,
                    from_custodian="Operator A", to_custodian="Custodian B", reason="Report custody event")
    add_note(db, case_id="CASE-TEST-001", body="Report note with <script>alert(1)</script>", actor=inv)


def test_report_content_all_formats(db: Database, users, seeded_case):
    inv = users["investigator"]
    _populate(db, inv)
    data = build_report_data(db, seeded_case)
    md, html_rep, js = render_markdown(data), render_html(data), render_json(data)
    for text in (md, html_rep, js):
        assert "CASE-TEST-001" in text
        assert "EV-RPT-001" in text and "EV-WRPT-001" in text
        assert "TAMPERED" in text and "INTACT" in text
        assert "Report custody event" in text
        assert "Conclusions" in text or "conclusions" in text
    assert "<script>alert(1)</script>" not in html_rep
    assert "&lt;script&gt;" in html_rep
    assert json.loads(js)["summary"]["tampered_count"] == 1
    assert json.loads(js)["timeline"]


def test_generate_report_writes_files_and_audits(db: Database, users, seeded_case, tmp_path):
    inv = users["investigator"]
    _populate(db, inv)
    result = generate_report(db, seeded_case, inv, output_dir=tmp_path / "out")
    assert all(path.is_file() for path in (__import__("pathlib").Path(p) for p in result["files"].values()))
    audit = db.fetchall("SELECT * FROM audit_log WHERE action = 'REPORT_GENERATED'")
    assert len(audit) == 1 and audit[0]["actor"] == "inv1"


def test_report_ui_and_api_downloads(client: TestClient, auth_headers, seeded_case, users, db):
    inv = auth_headers("inv1")
    _populate(db, users["investigator"])
    for fmt in ("md", "html", "json"):
        r = client.get(f"/api/cases/{seeded_case}/report/{fmt}", headers=inv)
        assert r.status_code == 200 and len(r.content) > 500
        assert "attachment" in r.headers.get("content-disposition", "")
    assert client.get(f"/api/cases/{seeded_case}/report", headers=inv).json()["case"]["id"] == seeded_case
