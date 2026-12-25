"""Case report generation (Markdown, HTML, JSON) from live SQLite data."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from .cases import require_case
from .custody import list_custody
from .db import Database, utc_now
from .evidence import list_access_history, list_evidence
from .notes import list_notes

REPORT_AUDIT_ACTIONS = {
    "CASE_STATUS_CHANGED", "CASE_UPDATED", "EVIDENCE_MODIFICATION_DENIED",
    "INTEGRITY_CHECK", "CUSTODY_TRANSFER_RECORDED", "REPORT_GENERATED",
}


def build_timeline(db: Database, case_id: str) -> list[dict[str, Any]]:
    """Merge case, evidence, integrity, custody, note and audit events chronologically."""
    require_case(db, case_id)
    events: list[dict[str, Any]] = []

    case = require_case(db, case_id)
    events.append({
        "timestamp": case["created_at"], "category": "CASE_EVENT", "actor": case["lead_investigator"],
        "summary": f"Case {case_id} opened ({case['title']})", "detail": case["description"],
    })

    for item in list_evidence(db, case_id):
        events.append({
            "timestamp": item["created_at"], "category": "EVIDENCE_ACQUIRED", "actor": item["created_by"],
            "summary": f"{item['kind']} evidence {item['id']} recorded: {item['filename']}",
            "detail": f"category={item['category']} sha256={item['sha256'][:16]}...",
        })

    checks = db.fetchall(
        "SELECT * FROM integrity_checks WHERE case_id = ? ORDER BY checked_at ASC, id ASC", (case_id,)
    )
    for chk in checks:
        events.append({
            "timestamp": chk["checked_at"], "category": "INTEGRITY_CHECK", "actor": chk["actor"],
            "summary": f"SHA-256 check on {chk['evidence_id']}: {chk['result']}",
            "detail": chk["notes"] or f"expected={chk['expected_sha256'][:16]}... observed={chk['observed_sha256'][:16] or 'N/A'}...",
        })

    for ev in list_custody(db, case_id):
        target = ev["evidence_id"] or "CASE"
        events.append({
            "timestamp": ev["event_time"], "category": "CUSTODY_TRANSFER", "actor": ev["actor"],
            "summary": f"Custody {target}: {ev['from_custodian']} -> {ev['to_custodian']}",
            "detail": ev["reason"],
        })

    for note in list_notes(db, case_id):
        events.append({
            "timestamp": note["created_at"], "category": "NOTE", "actor": note["author"],
            "summary": f"Investigator note #{note['id']}", "detail": note["body"],
        })

    audit_rows = db.fetchall(
        """SELECT * FROM audit_log
           WHERE target_id = ? AND action IN ('CASE_STATUS_CHANGED','CASE_UPDATED',
                 'EVIDENCE_MODIFICATION_DENIED','REPORT_GENERATED')
           ORDER BY timestamp ASC, id ASC""",
        (case_id,),
    )
    for row in audit_rows:
        events.append({
            "timestamp": row["timestamp"], "category": row["action"], "actor": row["actor"],
            "summary": row["action"].replace("_", " ").title(), "detail": row["detail"],
        })

    # Deterministic chronological ordering with stable tie-breakers.
    events.sort(key=lambda e: (e["timestamp"], e["category"], e["summary"], e["actor"]))
    return events


def _conclusions(case: dict[str, Any], evidence: list[dict[str, Any]], custody: list[dict[str, Any]]) -> list[str]:
    originals = [e for e in evidence if e["kind"] == "ORIGINAL"]
    working = [e for e in evidence if e["kind"] == "WORKING"]
    bad_originals = [e for e in originals if (e.get("last_integrity") or {}).get("result") in ("TAMPERED", "MISSING")]
    bad_working = [e for e in working if (e.get("last_integrity") or {}).get("result") in ("TAMPERED", "MISSING")]
    lines = [
        f"Case {case['id']} is currently {case['status']}, led by {case['lead_investigator']}.",
        (f"Inventory contains {len(originals)} ORIGINAL and {len(working)} WORKING evidence item(s); "
        f"{len(custody)} chain-of-custody transfer event(s) are recorded."),
    ]
    if bad_originals:
        lines.append("ALERT: integrity discrepancy detected on ORIGINAL evidence: " + ", ".join(e["id"] for e in bad_originals) + ". Escalate acquisition review.")
    else:
        lines.append("No integrity discrepancy was recorded against ORIGINAL evidence in this synthetic training case.")
    if bad_working:
        lines.append("Tamper detection observed on WORKING copy/copies: " + ", ".join(e["id"] for e in bad_working) + ". Original evidence remained unchanged.")
    lines.append("All data in this report is synthetic training material; findings apply only to the fabricated lab scenario.")
    return lines


def build_report_data(db: Database, case_id: str) -> dict[str, Any]:
    case = require_case(db, case_id)
    evidence = list_evidence(db, case_id)
    for item in evidence:
        item["integrity_status"] = (item.get("last_integrity") or {}).get("result", "UNVERIFIED")
    checks = db.fetchall(
        "SELECT * FROM integrity_checks WHERE case_id = ? ORDER BY checked_at ASC, id ASC", (case_id,)
    )
    audit = db.fetchall(
        """SELECT * FROM audit_log WHERE target_id = ? OR (target_type = 'case' AND target_id = ?)
           ORDER BY timestamp ASC, id ASC""",
        (case_id, case_id),
    )
    custody = list_custody(db, case_id)
    notes = list_notes(db, case_id)
    access = list_access_history(db, case_id)
    timeline = build_timeline(db, case_id)
    return {
        "generated_at": utc_now(),
        "tool": "Mirage Digital Forensics Investigation Workbench",
        "case": case,
        "summary": {
            "status": case["status"],
            "lead_investigator": case["lead_investigator"],
            "original_count": sum(1 for e in evidence if e["kind"] == "ORIGINAL"),
            "working_count": sum(1 for e in evidence if e["kind"] == "WORKING"),
            "integrity_checks": len(checks),
            "tampered_count": sum(1 for e in evidence if e["integrity_status"] == "TAMPERED"),
            "custody_events": len(custody),
            "notes": len(notes),
        },
        "evidence": evidence,
        "integrity_checks": checks,
        "custody": custody,
        "notes": notes,
        "access_history": access,
        "audit": audit,
        "timeline": timeline,
        "conclusions": _conclusions(case, evidence, custody),
    }


def _md_cell(value: Any) -> str:
    return html.escape(str(value or "")).replace("|", "\\|").replace("\n", " ")


def render_markdown(data: dict[str, Any]) -> str:
    case = data["case"]
    s = data["summary"]
    lines = [
        f"# Forensic Case Report — {case['id']}",
        "",
        f"**Title:** {case['title']}  ",
        f"**Status:** {case['status']}  ",
        f"**Lead Investigator:** {case['lead_investigator']}  ",
        f"**Created:** {case['created_at']}  ",
        f"**Updated:** {case['updated_at']}  ",
        f"**Report Generated:** {data['generated_at']}  ",
        f"**Tool:** {data['tool']}  ",
        "",
        "## Description",
        "",
        case["description"] or "_No description provided._",
        "",
        "## Executive Summary",
        "",
        f"- ORIGINAL evidence items: {s['original_count']}",
        f"- WORKING copies: {s['working_count']}",
        f"- SHA-256 integrity checks recorded: {s['integrity_checks']}",
        f"- Items with latest TAMPERED status: {s['tampered_count']}",
        f"- Chain-of-custody events: {s['custody_events']}",
        f"- Investigator notes: {s['notes']}",
        "",
        "## Evidence Inventory & Current Hash Status",
        "",
        "| ID | Kind | Filename | Category | Size (bytes) | SHA-256 | Latest Integrity | Acquired (UTC) | Parent |",
        "|---|---|---|---|---:|---|---|---|---|",
    ]
    for e in data["evidence"]:
        lines.append(
            "| " + " | ".join(_md_cell(v) for v in (
                e["id"], e["kind"], e["filename"], e["category"], e["size_bytes"],
                e["sha256"], e["integrity_status"], e["acquisition_time"], e["parent_evidence_id"] or "-",
            )) + " |"
        )
    lines += ["", "## SHA-256 Integrity Verification History", "",
              "| Checked (UTC) | Evidence | Result | Expected (prefix) | Observed (prefix) | Actor | Notes |",
              "|---|---|---|---|---|---|---|"]
    for c in data["integrity_checks"]:
        lines.append("| " + " | ".join(_md_cell(v) for v in (
            c["checked_at"], c["evidence_id"], c["result"], c["expected_sha256"][:16] + "...",
            (c["observed_sha256"][:16] + "...") if c["observed_sha256"] else "MISSING",
            c["actor"], c["notes"],
        )) + " |")
    lines += ["", "## Chain of Custody (append-only)", "",
              "| Time (UTC) | Evidence | From | To | Reason | Recorded By |",
              "|---|---|---|---|---|---|"]
    for k in data["custody"]:
        lines.append("| " + " | ".join(_md_cell(v) for v in (
            k["event_time"], k["evidence_id"] or "CASE", k["from_custodian"], k["to_custodian"],
            k["reason"], k["actor"],
        )) + " |")
    lines += ["", "## Investigator Notes", ""]
    if data["notes"]:
        for n in data["notes"]:
            lines.append(f"### Note #{n['id']} — {n['author']} ({n['author_role']}) at {n['created_at']}")
            lines.append("")
            lines.append(n["body"])
            lines.append("")
    else:
        lines.append("_No notes recorded._")
        lines.append("")
    lines += ["## Unified Investigation Timeline", "",
              "| Timestamp (UTC) | Category | Actor | Summary | Detail |",
              "|---|---|---|---|---|"]
    for ev in data["timeline"]:
        lines.append("| " + " | ".join(_md_cell(v) for v in (
            ev["timestamp"], ev["category"], ev["actor"], ev["summary"], ev["detail"],
        )) + " |")
    lines += ["", "## Evidence Access History", "",
              "| Accessed (UTC) | Evidence | Access Type | Actor | Detail |",
              "|---|---|---|---|---|"]
    for a in data["access_history"]:
        lines.append("| " + " | ".join(_md_cell(v) for v in (
            a["accessed_at"], a["evidence_id"], a["access_type"], a["actor"], a["detail"],
        )) + " |")
    lines += ["", "## Conclusions", ""]
    lines.extend(f"- {c}" for c in data["conclusions"])
    lines += ["", "---", "_Synthetic training evidence only. No real private data or malware was used._", ""]
    return "\n".join(lines)


_HTML_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Forensic Report {{ case.id }}</title>
<style>body{font-family:system-ui,Segoe UI,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a202c;line-height:1.5}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}th,td{border:1px solid #cbd5e1;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f1f5f9}code{background:#f1f5f9;padding:.1rem .3rem}h1,h2{border-bottom:1px solid #e2e8f0;padding-bottom:.3rem}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:4px;font-weight:600;background:#e2e8f0}
.INTACT{background:#dcfce7;color:#166534}.TAMPERED{background:#fee2e2;color:#991b1b}.MISSING{background:#fef3c7;color:#92400e}.UNVERIFIED{background:#e2e8f0}</style>
</head><body>
<h1>Forensic Case Report — {{ case.id }}</h1>
<p><span class="badge">{{ case.status }}</span> <strong>{{ case.title }}</strong></p>
<ul>
<li>Lead Investigator: {{ case.lead_investigator }}</li>
<li>Created (UTC): {{ case.created_at }} | Updated (UTC): {{ case.updated_at }}</li>
<li>Report Generated (UTC): {{ generated_at }} | Tool: {{ tool }}</li>
</ul>
<h2>Description</h2><p>{{ case.description or 'No description provided.' }}</p>
<h2>Executive Summary</h2><ul>
<li>ORIGINAL evidence: {{ summary.original_count }} | WORKING copies: {{ summary.working_count }}</li>
<li>Integrity checks: {{ summary.integrity_checks }} | TAMPERED latest status: {{ summary.tampered_count }}</li>
<li>Custody events: {{ summary.custody_events }} | Notes: {{ summary.notes }}</li>
</ul>
<h2>Evidence Inventory &amp; Current Hash Status</h2>
<table><thead><tr><th>ID</th><th>Kind</th><th>Filename</th><th>Category</th><th>Size</th><th>SHA-256</th><th>Integrity</th><th>Acquired (UTC)</th><th>Parent</th></tr></thead><tbody>
{% for e in evidence %}<tr><td>{{ e.id }}</td><td>{{ e.kind }}</td><td>{{ e.filename }}</td><td>{{ e.category }}</td><td>{{ e.size_bytes }}</td><td><code>{{ e.sha256 }}</code></td><td><span class="badge {{ e.integrity_status }}">{{ e.integrity_status }}</span></td><td>{{ e.acquisition_time }}</td><td>{{ e.parent_evidence_id or '-' }}</td></tr>{% endfor %}
</tbody></table>
<h2>SHA-256 Integrity Verification History</h2>
<table><thead><tr><th>Checked (UTC)</th><th>Evidence</th><th>Result</th><th>Expected</th><th>Observed</th><th>Actor</th><th>Notes</th></tr></thead><tbody>
{% for c in integrity_checks %}<tr><td>{{ c.checked_at }}</td><td>{{ c.evidence_id }}</td><td><span class="badge {{ c.result }}">{{ c.result }}</span></td><td><code>{{ c.expected_sha256[:16] }}...</code></td><td>{{ (c.observed_sha256[:16] ~ '...') if c.observed_sha256 else 'MISSING' }}</td><td>{{ c.actor }}</td><td>{{ c.notes }}</td></tr>{% endfor %}
</tbody></table>
<h2>Chain of Custody (append-only)</h2>
<table><thead><tr><th>Time (UTC)</th><th>Evidence</th><th>From</th><th>To</th><th>Reason</th><th>Recorded By</th></tr></thead><tbody>
{% for k in custody %}<tr><td>{{ k.event_time }}</td><td>{{ k.evidence_id or 'CASE' }}</td><td>{{ k.from_custodian }}</td><td>{{ k.to_custodian }}</td><td>{{ k.reason }}</td><td>{{ k.actor }}</td></tr>{% endfor %}
</tbody></table>
<h2>Investigator Notes</h2>
{% if notes %}{% for n in notes %}<h3>Note #{{ n.id }} — {{ n.author }} ({{ n.author_role }}) at {{ n.created_at }}</h3><p>{{ n.body }}</p>{% endfor %}{% else %}<p><em>No notes recorded.</em></p>{% endif %}
<h2>Unified Investigation Timeline</h2>
<table><thead><tr><th>Timestamp (UTC)</th><th>Category</th><th>Actor</th><th>Summary</th><th>Detail</th></tr></thead><tbody>
{% for ev in timeline %}<tr><td>{{ ev.timestamp }}</td><td>{{ ev.category }}</td><td>{{ ev.actor }}</td><td>{{ ev.summary }}</td><td>{{ ev.detail }}</td></tr>{% endfor %}
</tbody></table>
<h2>Evidence Access History</h2>
<table><thead><tr><th>Accessed (UTC)</th><th>Evidence</th><th>Type</th><th>Actor</th><th>Detail</th></tr></thead><tbody>
{% for a in access_history %}<tr><td>{{ a.accessed_at }}</td><td>{{ a.evidence_id }}</td><td>{{ a.access_type }}</td><td>{{ a.actor }}</td><td>{{ a.detail }}</td></tr>{% endfor %}
</tbody></table>
<h2>Conclusions</h2><ul>{% for c in conclusions %}<li>{{ c }}</li>{% endfor %}</ul>
<hr><p><em>Synthetic training evidence only. No real private data or malware was used.</em></p>
</body></html>
"""


def render_html(data: dict[str, Any]) -> str:
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    return env.from_string(_HTML_TEMPLATE).render(**data)


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"


def generate_report(
    db: Database,
    case_id: str,
    actor: dict[str, Any],
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate Markdown, HTML and JSON report files from live data and audit the export."""
    data = build_report_data(db, case_id)
    dest = Path(output_dir) if output_dir else db.settings.reports_dir
    dest.mkdir(parents=True, exist_ok=True)
    files = {
        "md": dest / f"{case_id}-report.md",
        "html": dest / f"{case_id}-report.html",
        "json": dest / f"{case_id}-report.json",
    }
    files["md"].write_text(render_markdown(data), encoding="utf-8")
    files["html"].write_text(render_html(data), encoding="utf-8")
    files["json"].write_text(render_json(data), encoding="utf-8")
    with db.connection() as conn:
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="REPORT_GENERATED", target_type="case", target_id=case_id,
            detail="formats=md,html,json",
        )
    return {"data": data, "files": {k: str(v) for k, v in files.items()},
            "markdown": files["md"].read_text(encoding="utf-8"),
            "html": files["html"].read_text(encoding="utf-8"),
            "json": files["json"].read_text(encoding="utf-8")}
