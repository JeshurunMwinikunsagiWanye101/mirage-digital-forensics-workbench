"""Append-only chain-of-custody transfer records."""

from __future__ import annotations

from typing import Any

from .cases import require_case
from .db import Database, utc_now


class CustodyError(ValueError):
    """Custody record validation error."""


def record_transfer(
    db: Database,
    *,
    case_id: str,
    actor: dict[str, Any],
    from_custodian: str,
    to_custodian: str,
    reason: str,
    evidence_id: str | None = None,
    event_time: str = "",
) -> dict[str, Any]:
    """Append a custody transfer event. No update or delete operations exist."""
    require_case(db, case_id)
    frm, to, why = from_custodian.strip(), to_custodian.strip(), reason.strip()
    if not (2 <= len(frm) <= 80) or not (2 <= len(to) <= 80):
        raise CustodyError("Custodian names must be 2-80 characters")
    if not (3 <= len(why) <= 1000):
        raise CustodyError("Transfer reason must be 3-1000 characters")
    if evidence_id is not None:
        item = db.fetchone("SELECT id, case_id FROM evidence WHERE id = ?", (evidence_id,))
        if not item or item["case_id"] != case_id:
            raise CustodyError("Evidence does not exist in this case")
    when = (event_time or "").strip() or utc_now()
    if len(when) > 40:
        raise CustodyError("event_time must be at most 40 characters")
    now = utc_now()
    with db.connection() as conn:
        cur = conn.execute(
            """INSERT INTO custody_events
               (case_id, evidence_id, from_custodian, to_custodian, reason,
                event_time, actor, actor_role, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (case_id, evidence_id, frm, to, why, when, actor["username"], actor["role"], now),
        )
        event_id = cur.lastrowid
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="CUSTODY_TRANSFER_RECORDED", target_type="custody_event", target_id=str(event_id),
            detail=f"case={case_id} evidence={evidence_id or 'CASE'} {frm}->{to}",
        )
    row = db.fetchone("SELECT * FROM custody_events WHERE id = ?", (event_id,))
    if row is None:
        raise RuntimeError(f"Custody event {event_id} not found after insert")
    return row


def list_custody(db: Database, case_id: str | None = None, evidence_id: str | None = None) -> list[dict[str, Any]]:
    clauses, params = [], []
    if case_id:
        clauses.append("case_id = ?")
        params.append(case_id)
    if evidence_id:
        clauses.append("evidence_id = ?")
        params.append(evidence_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    # Clauses are internal constants ("case_id = ?"); values stay bound parameters.
    sql = f"SELECT * FROM custody_events {where} ORDER BY event_time ASC, id ASC"  # nosec B608
    return db.fetchall(sql, tuple(params))
