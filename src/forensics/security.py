"""Cryptographic primitives, signed sessions, CSRF tokens and safe vault path handling."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from pathlib import Path
from typing import Any

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

logger = logging.getLogger("forensics.security")

SESSION_SALT = "mirage-forensics-session-v1"
_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class SecurityError(ValueError):
    """Raised for rejected security-sensitive input."""


def hash_password(password: str, iterations: int = 310_000) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if len(password) < 10 or len(password) > 256:
        raise ValueError("Password must be between 10 and 256 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time verification of a PBKDF2 password hash."""
    try:
        scheme, iter_s, salt_hex, hash_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, AttributeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_filename(filename: str) -> str:
    """Return a strictly safe filename or raise SecurityError (rejects traversal)."""
    if not isinstance(filename, str) or not filename:
        raise SecurityError("Filename is required")
    if "/" in filename or "\\" in filename or ".." in filename or "\x00" in filename:
        raise SecurityError("Filename must not contain path separators or '..'")
    name = filename.strip()
    if not _FILENAME_RE.match(name):
        raise SecurityError("Filename may only contain letters, digits, dot, dash and underscore")
    if name.upper().split(".")[0] in _WINDOWS_RESERVED:
        raise SecurityError("Filename uses a reserved device name")
    return name


def safe_vault_path(vault_root: Path, relpath: str) -> Path:
    """Resolve a relative path strictly inside the evidence vault root."""
    if not isinstance(relpath, str) or not relpath:
        raise SecurityError("Vault path is required")
    if relpath.startswith("/") or relpath.startswith("\\") or ":" in relpath:
        raise SecurityError("Absolute paths are not permitted")
    parts = relpath.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SecurityError("Path traversal is not permitted")
    root = vault_root.resolve()
    candidate = (root / relpath.replace("\\", "/")).resolve()
    if not candidate.is_relative_to(root):
        raise SecurityError("Resolved path escapes the evidence vault")
    return candidate


class SessionManager:
    """Signed, time-limited session tokens carrying a CSRF nonce."""

    def __init__(self, secret_key: str, ttl_seconds: int) -> None:
        self._serializer = URLSafeTimedSerializer(secret_key, salt=SESSION_SALT)
        self.ttl_seconds = ttl_seconds

    def issue(self, user_id: int, username: str, role: str) -> tuple[str, str]:
        csrf = secrets.token_urlsafe(24)
        payload: dict[str, Any] = {"uid": user_id, "usr": username, "rol": role, "csrf": csrf}
        return self._serializer.dumps(payload), csrf

    def verify(self, token: str) -> dict[str, Any] | None:
        if not token or len(token) > 2048:
            return None
        try:
            payload = self._serializer.loads(token, max_age=self.ttl_seconds)
        except SignatureExpired:
            logger.info("Rejected expired session token")
            return None
        except BadSignature:
            logger.info("Rejected invalid session token signature")
            return None
        if not isinstance(payload, dict) or not all(k in payload for k in ("uid", "usr", "rol", "csrf")):
            return None
        return payload

    @staticmethod
    def constant_time_equal(a: str, b: str) -> bool:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
