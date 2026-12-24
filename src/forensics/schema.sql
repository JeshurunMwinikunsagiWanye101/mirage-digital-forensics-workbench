-- Mirage Digital Forensics Investigation Workbench — SQLite schema
-- All timestamps are UTC ISO-8601 strings with trailing 'Z'.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'investigator', 'viewer')),
    display_name  TEXT NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL CHECK (status IN ('OPEN', 'ACTIVE', 'CLOSED')),
    lead_investigator TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id                 TEXT PRIMARY KEY,
    case_id            TEXT NOT NULL REFERENCES cases(id),
    filename           TEXT NOT NULL,
    category           TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL CHECK (size_bytes >= 0),
    acquisition_time   TEXT NOT NULL,
    source_description TEXT NOT NULL DEFAULT '',
    sha256             TEXT NOT NULL CHECK (length(sha256) = 64),
    kind               TEXT NOT NULL CHECK (kind IN ('ORIGINAL', 'WORKING')),
    parent_evidence_id TEXT REFERENCES evidence(id),
    acquisition_notes  TEXT NOT NULL DEFAULT '',
    vault_relpath      TEXT NOT NULL UNIQUE,
    created_by         TEXT NOT NULL,
    created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrity_checks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     TEXT NOT NULL REFERENCES evidence(id),
    case_id         TEXT NOT NULL REFERENCES cases(id),
    result          TEXT NOT NULL CHECK (result IN ('INTACT', 'TAMPERED', 'MISSING')),
    expected_sha256 TEXT NOT NULL,
    observed_sha256 TEXT NOT NULL DEFAULT '',
    checked_at      TEXT NOT NULL,
    actor           TEXT NOT NULL,
    actor_role      TEXT NOT NULL,
    notes           TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS custody_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        TEXT NOT NULL REFERENCES cases(id),
    evidence_id    TEXT REFERENCES evidence(id),
    from_custodian TEXT NOT NULL,
    to_custodian   TEXT NOT NULL,
    reason         TEXT NOT NULL,
    event_time     TEXT NOT NULL,
    actor          TEXT NOT NULL,
    actor_role     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT NOT NULL REFERENCES cases(id),
    author      TEXT NOT NULL,
    author_role TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_access (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL REFERENCES evidence(id),
    case_id     TEXT NOT NULL REFERENCES cases(id),
    actor       TEXT NOT NULL,
    actor_role  TEXT NOT NULL,
    access_type TEXT NOT NULL CHECK (access_type IN ('VIEW', 'DOWNLOAD', 'HASH_CHECK', 'METADATA')),
    detail      TEXT NOT NULL DEFAULT '',
    accessed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    actor_role  TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id   TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id, kind);
CREATE INDEX IF NOT EXISTS idx_integrity_evidence ON integrity_checks(evidence_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_custody_case ON custody_events(case_id, event_time);
CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id, created_at);
CREATE INDEX IF NOT EXISTS idx_access_evidence ON evidence_access(evidence_id, accessed_at);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp, id);

-- Append-only guarantees at the storage layer.
CREATE TRIGGER IF NOT EXISTS trg_evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_no_delete
BEFORE DELETE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_custody_no_update
BEFORE UPDATE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_custody_no_delete
BEFORE DELETE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
