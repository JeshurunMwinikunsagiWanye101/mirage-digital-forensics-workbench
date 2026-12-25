"""Evidence acquisition, working copies, confined storage and SHA-256 integrity verification."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

from .cases import require_case
from .db import Database, utc_now
from .security import (
    SecurityError,
    safe_vault_path,
    sanitize_filename,
    sha256_bytes,
    sha256_file,
)

EVIDENCE_ID_RE = re.compile(r"^EV-[A-Za-z0-9_-]{1,40}$")
CATEGORIES = ("log", "csv", "text", "config", "binary", "other")


class EvidenceError(ValueError):
    """Evidence validation, integrity or storage error."""


def validate_evidence_id(evidence_id: str) -> str:
    if not isinstance(evidence_id, str) or not EVIDENCE_ID_RE.match(evidence_id):
        raise EvidenceError("Evidence ID must match EV-<alphanumeric/_/-> (max 40 chars after prefix)")
    return evidence_id


def _vault(db: Database) -> Path:
    return db.settings.vault_dir


def _log_access(
    db: Database,
    *,
    evidence_id: str,
    case_id: str,
    actor: dict[str, Any],
    access_type: str,
    detail: str = "",
) -> None:
    with db.connection() as conn:
        conn.execute(
            """INSERT INTO evidence_access
               (evidence_id, case_id, actor, actor_role, access_type, detail, accessed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, case_id, actor["username"], actor["role"], access_type, detail[:500], utc_now()),
        )


def import_evidence(
    db: Database,
    *,
    case_id: str,
    evidence_id: str,
    filename: str,
    category: str,
    source_bytes: bytes,
    actor: dict[str, Any],
    acquisition_time: str = "",
    source_description: str = "",
    acquisition_notes: str = "",
) -> dict[str, Any]:
    """Acquire an ORIGINAL evidence item exactly once into the read-only vault area."""
    case = require_case(db, case_id)
    if case["status"] == "CLOSED":
        raise EvidenceError("Closed cases do not accept new evidence")
    evidence_id = validate_evidence_id(evidence_id)
    safe_name = sanitize_filename(filename)
    if category not in CATEGORIES:
        raise EvidenceError(f"Category must be one of: {', '.join(CATEGORIES)}")
    if not isinstance(source_bytes, (bytes, bytearray)) or not source_bytes:
        raise EvidenceError("Evidence content must be non-empty bytes")
    if len(source_bytes) > db.settings.max_upload_bytes:
        raise EvidenceError(f"Evidence exceeds maximum upload size of {db.settings.max_upload_bytes} bytes")
    for field_name, value, limit in (
        ("source_description", source_description, 1000),
        ("acquisition_notes", acquisition_notes, 2000),
    ):
        if len(value) > limit:
            raise EvidenceError(f"{field_name} must be at most {limit} characters")
    digest = sha256_bytes(bytes(source_bytes))
    now = utc_now()
    acq_time = acquisition_time.strip() or now
    if len(acq_time) > 40:
        raise EvidenceError("acquisition_time must be at most 40 characters")
    relpath = f"originals/{case_id}/{evidence_id}_{safe_name}"
    target = safe_vault_path(_vault(db), relpath)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("xb") as fh:
            fh.write(source_bytes)
    except FileExistsError as exc:
        raise EvidenceError("Evidence file already exists in vault") from exc
    with db.connection() as conn:
        try:
            conn.execute(
                """INSERT INTO evidence
                   (id, case_id, filename, category, size_bytes, acquisition_time,
                    source_description, sha256, kind, parent_evidence_id, acquisition_notes,
                    vault_relpath, created_by, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ORIGINAL', NULL, ?, ?, ?, ?)""",
                (evidence_id, case_id, safe_name, category, len(source_bytes), acq_time,
                 source_description.strip(), digest, acquisition_notes.strip(), relpath,
                 actor["username"], now),
            )
        except Exception:
            target.unlink(missing_ok=True)
            raise
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="EVIDENCE_ACQUIRED", target_type="evidence", target_id=evidence_id,
            detail=f"case={case_id} kind=ORIGINAL file={safe_name} sha256={digest[:16]}...",
        )
    _log_access(db, evidence_id=evidence_id, case_id=case_id, actor=actor,
                access_type="METADATA", detail="original acquired")
    return get_evidence(db, evidence_id, actor=actor, log_view=False)  # type: ignore[return-value]


def import_evidence_from_sample(
    db: Database,
    *,
    case_id: str,
    evidence_id: str,
    sample_path: Path,
    category: str,
    actor: dict[str, Any],
    source_description: str = "",
    acquisition_notes: str = "",
    acquisition_time: str = "",
) -> dict[str, Any]:
    """Acquire a synthetic sample file located inside the samples directory only."""
    samples_root = db.settings.samples_dir.resolve()
    candidate = sample_path.resolve()
    if not candidate.is_relative_to(samples_root) or not candidate.is_file():
        raise SecurityError("Source sample must be a regular file inside the samples directory")
    if candidate.stat().st_size > db.settings.max_upload_bytes:
        raise EvidenceError("Sample exceeds maximum upload size")
    return import_evidence(
        db, case_id=case_id, evidence_id=evidence_id, filename=candidate.name,
        category=category, source_bytes=candidate.read_bytes(), actor=actor,
        acquisition_time=acquisition_time, source_description=source_description,
        acquisition_notes=acquisition_notes,
    )


def create_working_copy(
    db: Database,
    *,
    evidence_id: str,
    actor: dict[str, Any],
    new_evidence_id: str | None = None,
    examination_notes: str = "",
) -> dict[str, Any]:
    original = get_evidence(db, evidence_id, actor=actor, log_view=False)
    if original is None:
        raise EvidenceError("Evidence not found")
    if original["kind"] != "ORIGINAL":
        raise EvidenceError("Working copies may only be created from ORIGINAL evidence")
    case = require_case(db, original["case_id"])
    if case["status"] == "CLOSED":
        raise EvidenceError("Closed cases do not accept new working copies")
    copy_id = validate_evidence_id(new_evidence_id or f"EV-W{ uuid.uuid4().hex[:10].upper()}")
    source = safe_vault_path(_vault(db), original["vault_relpath"])
    if not source.is_file():
        raise EvidenceError("Original evidence file is missing; cannot create working copy")
    data = source.read_bytes()
    digest = sha256_bytes(data)
    if digest != original["sha256"]:
        raise EvidenceError("Original evidence hash does not match record; acquisition aborted")
    safe_name = sanitize_filename(original["filename"])
    relpath = f"working/{original['case_id']}/{copy_id}_{safe_name}"
    target = safe_vault_path(_vault(db), relpath)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as fh:
        fh.write(data)
    now = utc_now()
    with db.connection() as conn:
        conn.execute(
            """INSERT INTO evidence
               (id, case_id, filename, category, size_bytes, acquisition_time,
                source_description, sha256, kind, parent_evidence_id, acquisition_notes,
                vault_relpath, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'WORKING', ?, ?, ?, ?, ?)""",
            (copy_id, original["case_id"], safe_name, original["category"], len(data),
             now, f"Working copy of {evidence_id}", digest, evidence_id,
             (examination_notes or f"Examination copy of ORIGINAL {evidence_id}")[:2000],
             relpath, actor["username"], now),
        )
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="WORKING_COPY_CREATED", target_type="evidence", target_id=copy_id,
            detail=f"parent={evidence_id} sha256={digest[:16]}...",
        )
    _log_access(db, evidence_id=evidence_id, case_id=original["case_id"], actor=actor,
                access_type="VIEW", detail="read to create working copy")
    return get_evidence(db, copy_id, actor=actor, log_view=False)  # type: ignore[return-value]


def verify_integrity(db: Database, evidence_id: str, actor: dict[str, Any], notes: str = "") -> dict[str, Any]:
    """Recompute SHA-256 and persist an INTACT / TAMPERED / MISSING check."""
    item = get_evidence(db, evidence_id, actor=actor, log_view=False)
    if item is None:
        raise EvidenceError("Evidence not found")
    path = safe_vault_path(_vault(db), item["vault_relpath"])
    expected = item["sha256"]
    if not path.is_file():
        result, observed = "MISSING", ""
        detail = "vault file not found"
    else:
        observed = sha256_file(path)
        result = "INTACT" if observed == expected else "TAMPERED"
        detail = "hash matches recorded SHA-256" if result == "INTACT" else "hash differs from recorded SHA-256"
    now = utc_now()
    with db.connection() as conn:
        conn.execute(
            """INSERT INTO integrity_checks
               (evidence_id, case_id, result, expected_sha256, observed_sha256,
                checked_at, actor, actor_role, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, item["case_id"], result, expected, observed, now,
             actor["username"], actor["role"], notes[:1000]),
        )
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="INTEGRITY_CHECK", target_type="evidence", target_id=evidence_id,
            detail=f"result={result} {detail}",
        )
    _log_access(db, evidence_id=evidence_id, case_id=item["case_id"], actor=actor,
                access_type="HASH_CHECK", detail=f"result={result}")
    updated = get_evidence(db, evidence_id, actor=actor, log_view=False)
    if updated is None:
        raise RuntimeError(f"Evidence {evidence_id} not found after integrity check")
    updated["last_check"] = {
        "result": result, "expected_sha256": expected, "observed_sha256": observed,
        "checked_at": now, "actor": actor["username"],
    }
    return updated


def latest_integrity(db: Database, evidence_id: str) -> dict[str, Any] | None:
    return db.fetchone(
        """SELECT * FROM integrity_checks WHERE evidence_id = ?
           ORDER BY checked_at DESC, id DESC LIMIT 1""",
        (evidence_id,),
    )


def get_evidence(db: Database, evidence_id: str, actor: dict[str, Any] | None = None, log_view: bool = True) -> dict[str, Any] | None:
    validate_evidence_id(evidence_id)
    row = db.fetchone("SELECT * FROM evidence WHERE id = ?", (evidence_id,))
    if row is None:
        return None
    row["last_integrity"] = latest_integrity(db, evidence_id)
    if log_view and actor is not None:
        _log_access(db, evidence_id=evidence_id, case_id=row["case_id"], actor=actor,
                    access_type="VIEW", detail="evidence detail viewed")
    return row


def list_evidence(db: Database, case_id: str | None = None) -> list[dict[str, Any]]:
    if case_id:
        rows = db.fetchall(
            "SELECT * FROM evidence WHERE case_id = ? ORDER BY kind DESC, created_at ASC, id ASC",
            (case_id,),
        )
    else:
        rows = db.fetchall("SELECT * FROM evidence ORDER BY created_at ASC, id ASC")
    latest = db.fetchall(
        """SELECT ic.* FROM integrity_checks ic
           INNER JOIN (SELECT evidence_id, MAX(id) AS max_id FROM integrity_checks GROUP BY evidence_id) m
           ON ic.id = m.max_id"""
    )
    by_item = {r["evidence_id"]: r for r in latest}
    for row in rows:
        row["last_integrity"] = by_item.get(row["id"])
    return rows


def read_evidence_bytes(db: Database, evidence_id: str, actor: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    item = get_evidence(db, evidence_id, actor=actor, log_view=False)
    if item is None:
        raise EvidenceError("Evidence not found")
    path = safe_vault_path(_vault(db), item["vault_relpath"])
    if not path.is_file():
        raise EvidenceError("Evidence file is missing in vault")
    data = path.read_bytes()
    _log_access(db, evidence_id=evidence_id, case_id=item["case_id"], actor=actor,
                access_type="DOWNLOAD", detail=f"downloaded {len(data)} bytes")
    with db.connection() as conn:
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="EVIDENCE_DOWNLOADED", target_type="evidence", target_id=evidence_id,
            detail=f"kind={item['kind']} bytes={len(data)}",
        )
    return data, item


def log_denied_modification(db: Database, evidence_id: str, actor: dict[str, Any], attempt: str) -> None:
    """Record an attempted modification without altering evidence records or files."""
    row = db.fetchone("SELECT case_id, kind FROM evidence WHERE id = ?", (evidence_id,))
    with db.connection() as conn:
        db.audit(
            conn, actor=actor["username"], actor_role=actor["role"],
            action="EVIDENCE_MODIFICATION_DENIED", target_type="evidence", target_id=evidence_id,
            detail=f"kind={row['kind'] if row else 'UNKNOWN'} attempt={attempt[:400]}",
        )


def list_access_history(db: Database, case_id: str | None = None) -> list[dict[str, Any]]:
    if case_id:
        return db.fetchall(
            "SELECT * FROM evidence_access WHERE case_id = ? ORDER BY accessed_at ASC, id ASC",
            (case_id,),
        )
    return db.fetchall("SELECT * FROM evidence_access ORDER BY accessed_at ASC, id ASC")
