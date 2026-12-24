"""Case lifecycle management and enforced status transitions."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .db import Database, utc_now

CASE_ID_RE = re.compile(r"^CASE-[A-Za-z0-9_-]{1,40}$")
STATUSES = ("OPEN", "ACTIVE", "CLOSED")
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"ACTIVE", "CLOSED"},
    "ACTIVE": {"CLOSED"},
    "CLOSED": set(),
}


class CaseError(ValueError):
    """Case validation or lifecycle error."""


def validate_case_id(case_id: str) -> str:
    if not isinstance(case_id, str) or not CASE_ID_RE.match(case_id):
        raise CaseError("Case ID must match CASE-<alphanumeric/_/-> (max 40 chars after prefix)")
    return case_id


def create_case(
    db: Database,
    *,
    case_id: str,
    title: str,
    description: str = "",
    lead_investigator: str,
    actor: dict[str, Any],
    status: str = "OPEN",
) -> dict[str, Any]:
    case_id = validate_case_id(case_id)
    title = (title or "").strip()
    lead = (lead_investigator or "").strip()
    if not (3 <= len(title) <= 160):
        raise CaseError("Title must be 3-160 characters")
    if not (2 <= len(lead) <= 80):
        raise CaseError("Lead investigator must be 2-80 characters")
    if len(description) > 4000:
        raise CaseError("Description must be at most 4000 characters")
    if status != "OPEN":
        raise CaseError("New cases must start in OPEN status")
    now = utc_now()
    with db.connection() as conn:
        try:
            conn.execute(
                """INSERT INTO cases (id, title, description, status, lead_investigator, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (case_id, title, description.strip(), status, lead, now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise CaseError(f"Case {case_id} already exists") from exc
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="CASE_CREATED", target_type="case", target_id=case_id,
            detail=f"status=OPEN lead={lead}",
        )
    return get_case(db, case_id)  # type: ignore[return-value]


def get_case(db: Database, case_id: str) -> dict[str, Any] | None:
    validate_case_id(case_id)
    return db.fetchone("SELECT * FROM cases WHERE id = ?", (case_id,))


def require_case(db: Database, case_id: str) -> dict[str, Any]:
    case = get_case(db, case_id)
    if case is None:
        raise CaseError("Case not found")
    return case


def list_cases(db: Database) -> list[dict[str, Any]]:
    return db.fetchall(
        """SELECT c.*,
                  (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) AS evidence_count,
                  (SELECT COUNT(*) FROM custody_events k WHERE k.case_id = c.id) AS custody_count
           FROM cases c ORDER BY c.created_at DESC, c.id DESC"""
    )


def update_case_status(
    db: Database,
    case_id: str,
    new_status: str,
    actor: dict[str, Any],
    reason: str = "",
) -> dict[str, Any]:
    case = require_case(db, case_id)
    if new_status not in STATUSES:
        raise CaseError(f"Invalid status: {new_status}")
    old_status = case["status"]
    if new_status not in ALLOWED_TRANSITIONS[old_status]:
        with db.connection() as conn:
            db.audit(
                conn, actor=actor["username"], actor_role=actor["role"],
                action="CASE_STATUS_TRANSITION_DENIED", target_type="case", target_id=case_id,
                detail=f"{old_status}->{new_status}",
            )
        raise CaseError(f"Illegal status transition {old_status} -> {new_status}")
    if len(reason) > 1000:
        raise CaseError("Reason must be at most 1000 characters")
    now = utc_now()
    with db.connection() as conn:
        conn.execute(
            "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, now, case_id),
        )
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="CASE_STATUS_CHANGED", target_type="case", target_id=case_id,
            detail=f"{old_status}->{new_status}; reason={reason.strip()[:500]}",
        )
    return require_case(db, case_id)


def update_case_details(
    db: Database,
    case_id: str,
    actor: dict[str, Any],
    *,
    title: str | None = None,
    description: str | None = None,
    lead_investigator: str | None = None,
) -> dict[str, Any]:
    case = require_case(db, case_id)
    if case["status"] == "CLOSED":
        with db.connection() as conn:
            db.audit(
                conn, actor=actor["username"], actor_role=actor["role"],
                action="CASE_UPDATE_DENIED", target_type="case", target_id=case_id,
                detail="closed case is read-only",
            )
        raise CaseError("Closed cases cannot be modified")
    new_title = case["title"] if title is None else title.strip()
    new_desc = case["description"] if description is None else description.strip()
    new_lead = case["lead_investigator"] if lead_investigator is None else lead_investigator.strip()
    if not (3 <= len(new_title) <= 160) or not (2 <= len(new_lead) <= 80) or len(new_desc) > 4000:
        raise CaseError("Invalid case metadata length")
    with db.connection() as conn:
        conn.execute(
            """UPDATE cases SET title = ?, description = ?, lead_investigator = ?, updated_at = ?
               WHERE id = ?""",
            (new_title, new_desc, new_lead, utc_now(), case_id),
        )
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="CASE_UPDATED", target_type="case", target_id=case_id,
            detail="metadata updated",
        )
    return require_case(db, case_id)
