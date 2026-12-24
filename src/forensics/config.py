"""Environment-driven configuration for the forensics workbench."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: never overrides existing process environment."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    db_path: Path
    vault_dir: Path
    reports_dir: Path
    samples_dir: Path
    secret_key: str
    max_upload_bytes: int
    session_ttl_seconds: int
    pbkdf2_iterations: int
    ephemeral_secret: bool = False

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "Settings":
        root = Path(base_dir) if base_dir else PROJECT_ROOT
        _load_dotenv(root / ".env")
        raw_secret = os.environ.get("FORENSICS_SECRET_KEY", "").strip()
        ephemeral = not raw_secret
        if ephemeral:
            raw_secret = secrets.token_urlsafe(48)
        max_upload = int(os.environ.get("FORENSICS_MAX_UPLOAD_BYTES", "1048576"))
        if max_upload < 1024 or max_upload > 50 * 1024 * 1024:
            raise ValueError("FORENSICS_MAX_UPLOAD_BYTES must be between 1024 and 52428800")
        ttl = int(os.environ.get("FORENSICS_SESSION_TTL_SECONDS", "28800"))
        if ttl < 60 or ttl > 7 * 24 * 3600:
            raise ValueError("FORENSICS_SESSION_TTL_SECONDS must be between 60 and 604800")
        iterations = int(os.environ.get("FORENSICS_PBKDF2_ITERATIONS", "310000"))
        if iterations < 100_000:
            raise ValueError("FORENSICS_PBKDF2_ITERATIONS must be at least 100000")
        def path_env(key: str, default: str) -> Path:
            value = Path(os.environ.get(key, default))
            return value if value.is_absolute() else (root / value)

        return cls(
            db_path=path_env("FORENSICS_DB_PATH", "data/forensics.db"),
            vault_dir=path_env("FORENSICS_VAULT_DIR", "data/evidence_vault"),
            reports_dir=path_env("FORENSICS_REPORTS_DIR", "data/reports"),
            samples_dir=path_env("FORENSICS_SAMPLES_DIR", "samples"),
            secret_key=raw_secret,
            max_upload_bytes=max_upload,
            session_ttl_seconds=ttl,
            pbkdf2_iterations=iterations,
            ephemeral_secret=ephemeral,
        )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


def set_settings(settings: Settings | None) -> None:
    """Override cached settings (used by tests and demo scripts)."""
    global _settings
    _settings = settings
