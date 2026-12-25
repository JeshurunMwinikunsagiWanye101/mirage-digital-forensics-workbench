"""Local user accounts, authentication, signed sessions and role-based access control."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from typing import Any

from fastapi import HTTPException, Request, status

from .db import Database, utc_now
from .security import SecurityError, SessionManager, hash_password, verify_password

logger = logging.getLogger("forensics.auth")

ROLES = ("admin", "investigator", "viewer")
SESSION_COOKIE = "mirage_session"
CSRF_COOKIE = "mirage_csrf"


class AuthError(ValueError):
    """Authentication or authorisation failure."""


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_session_manager(request: Request) -> SessionManager:
    return request.app.state.sessions


def create_user(
    db: Database,
    *,
    username: str,
    password: str,
    role: str,
    display_name: str | None = None,
    iterations: int | None = None,
    actor: str = "system",
    actor_role: str = "system",
) -> dict[str, Any]:
    """Create a local account with a PBKDF2 hash and audit the action."""
    if role not in ROLES:
        raise AuthError(f"Invalid role: {role}")
    username = (username or "").strip()
    if not (3 <= len(username) <= 40) or not all(c.isalnum() or c in "_-." for c in username):
        raise AuthError("Username must be 3-40 characters (letters, digits, _ . -)")
        raise AuthError("Username contains unsupported characters")
    iters = iterations if iterations is not None else db.settings.pbkdf2_iterations
    try:
        pw_hash = hash_password(password, iters)
    except ValueError as exc:
        raise AuthError(str(exc)) from exc
    now = utc_now()
    display = (display_name or username).strip()[:80]
    with db.connection() as conn:
        try:
            cur = conn.execute(
                """INSERT INTO users (username, password_hash, role, display_name, active, created_at)
                   VALUES (?, ?, ?, ?, 1, ?)""",
                (username, pw_hash, role, display, now),
            )
        except sqlite3.IntegrityError as exc:
            raise AuthError("Username already exists") from exc
        user_id = cur.lastrowid
        db.audit(
            conn,
            actor=actor,
            actor_role=actor_role,
            action="USER_CREATED",
            target_type="user",
            target_id=username,
            detail=f"role={role}",
        )
    return {"id": user_id, "username": username, "role": role, "display_name": display, "active": 1}


def authenticate(db: Database, username: str, password: str) -> dict[str, Any] | None:
    """Verify credentials; returns public user row or None (no user enumeration)."""
    row = db.fetchone("SELECT * FROM users WHERE username = ?", ((username or "").strip(),))
    if not row or not row["active"]:
        # Constant-work dummy check reduces timing signal for unknown users.
        verify_password(password, "pbkdf2_sha256$310000$" + "00" * 16 + "$" + "00" * 32)
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "display_name": row["display_name"],
        "active": row["active"],
        "created_at": row["created_at"],
    }


def list_users(db: Database) -> list[dict[str, Any]]:
    return db.fetchall(
        "SELECT id, username, role, display_name, active, created_at FROM users ORDER BY id"
    )


def user_by_id(db: Database, user_id: int) -> dict[str, Any] | None:
    return db.fetchone(
        "SELECT id, username, role, display_name, active, created_at FROM users WHERE id = ?",
        (user_id,),
    )


def issue_session(manager: SessionManager, user: dict[str, Any]) -> tuple[str, str]:
    return manager.issue(int(user["id"]), user["username"], user["role"])


def resolve_token(db: Database, manager: SessionManager, token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Return (user, session_payload) if signature, TTL and DB state are valid."""
    payload = manager.verify(token)
    if not payload:
        return None
    user = user_by_id(db, int(payload["uid"]))
    if not user or not user["active"] or user["username"] != payload["usr"] or user["role"] != payload["rol"]:
        return None
    return user, payload


def extract_token(request: Request) -> tuple[str | None, bool]:
    """Return (token, from_cookie). Bearer header takes priority over cookie."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip(), False
    return request.cookies.get(SESSION_COOKIE), True


async def get_optional_session(request: Request) -> dict[str, Any] | None:
    """Return context dict {user, csrf_token, from_cookie} or None."""
    token, from_cookie = extract_token(request)
    if not token:
        return None
    resolved = resolve_token(get_db(request), get_session_manager(request), token)
    if not resolved:
        return None
    user, payload = resolved
    return {"user": user, "csrf_token": payload["csrf"], "from_cookie": from_cookie}


def require_role(*allowed_roles: str) -> Callable:
    """FastAPI dependency enforcing authentication, RBAC and CSRF for cookie writes."""

    async def dependency(request: Request) -> dict[str, Any]:
        ctx = await get_optional_session(request)
        if ctx is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        user = ctx["user"]
        if user["role"] not in allowed_roles:
            logger.info("RBAC denied user=%s role=%s for %s %s", user["username"], user["role"], request.method, request.url.path)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        if ctx["from_cookie"] and request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            supplied = request.headers.get("x-csrf-token", "")
            if not supplied and "application/x-www-form-urlencoded" in request.headers.get("content-type", ""):
                form = await request.form()
                supplied = str(form.get("csrf_token", ""))
            if not supplied or not SessionManager.constant_time_equal(supplied, ctx["csrf_token"]):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")
        return ctx

    return dependency


require_auth = require_role("admin", "investigator", "viewer")
require_investigator = require_role("admin", "investigator")
require_admin = require_role("admin")


def audit_action(
    db: Database,
    *,
    actor: dict[str, Any] | str,
    actor_role: str | None = None,
    action: str,
    target_type: str,
    target_id: str = "",
    detail: str = "",
) -> None:
    if isinstance(actor, dict):
        name, role = actor["username"], actor["role"]
    else:
        name, role = actor, actor_role or "system"
    with db.connection() as conn:
        db.audit(conn, actor=name, actor_role=role, action=action, target_type=target_type, target_id=str(target_id), detail=detail)


__all__ = [
    "CSRF_COOKIE",
    "ROLES",
    "SESSION_COOKIE",
    "AuthError",
    "SecurityError",
    "audit_action",
    "authenticate",
    "create_user",
    "extract_token",
    "get_db",
    "get_optional_session",
    "get_session_manager",
    "issue_session",
    "list_users",
    "require_admin",
    "require_auth",
    "require_investigator",
    "require_role",
    "resolve_token",
    "user_by_id",
]
