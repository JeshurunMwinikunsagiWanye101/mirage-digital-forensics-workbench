"""Investigator notes (append-only)."""

from __future__ import annotations

from typing import Any

from .cases import require_case
from .db import Database, utc_now


class NoteError(ValueError):
    """Note validation error."""


def add_note(db: Database, *, case_id: str, body: str, actor: dict[str, Any]) -> dict[str, Any]:
    require_case(db, case_id)
    text = (body or "").strip()
    if not (3 <= len(text) <= 5000):
        raise NoteError("Note must be between 3 and 5000 characters")
    now = utc_now()
    with db.connection() as conn:
        cur = conn.execute(
            "INSERT INTO notes (case_id, author, author_role, body, created_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, actor["username"], actor["role"], text, now),
        )
        note_id = cur.lastrowid
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="NOTE_ADDED", target_type="note", target_id=str(note_id),
            detail=f"case={case_id} chars={len(text)}",
        )
    row = db.fetchone("SELECT * FROM notes WHERE id = ?", (note_id,))
    if row is None:
        raise RuntimeError(f"Note {note_id} not found after insert")
    return row


def list_notes(db: Database, case_id: str | None = None) -> list[dict[str, Any]]:
    if case_id:
        return db.fetchall("SELECT * FROM notes WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,))
    return db.fetchall("SELECT * FROM notes ORDER BY created_at ASC, id ASC")
