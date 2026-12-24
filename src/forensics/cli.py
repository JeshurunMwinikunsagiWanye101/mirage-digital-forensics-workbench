"""Command-line interface for local administration and verification."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .auth import AuthError, create_user
from .cases import CaseError, list_cases
from .config import Settings, get_settings
from .db import Database
from .evidence import EvidenceError, get_evidence, verify_integrity
from .reports import generate_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m forensics.cli",
        description="Mirage Digital Forensics Investigation Workbench CLI (synthetic data only)",
    )
    parser.add_argument("--db", type=Path, help="Override SQLite database path")
    parser.add_argument("--vault", type=Path, help="Override evidence vault directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Initialise SQLite schema")
    p_user = sub.add_parser("create-user", help="Create a local user account")
    p_user.add_argument("username")
    p_user.add_argument("--role", choices=("admin", "investigator", "viewer"), required=True)
    p_user.add_argument("--password-env", default="FORENSICS_NEW_USER_PASSWORD",
                        help="Environment variable holding the password (never pass on CLI)")
    p_user.add_argument("--display-name", default="")

    sub.add_parser("list-cases", help="List cases in the database")
    p_verify = sub.add_parser("verify", help="Run SHA-256 integrity verification on an evidence ID")
    p_verify.add_argument("evidence_id")
    p_verify.add_argument("--actor", default="cli")
    p_verify.add_argument("--role", default="admin")

    p_report = sub.add_parser("report", help="Generate MD/HTML/JSON report for a case")
    p_report.add_argument("case_id")
    p_report.add_argument("--output-dir", type=Path, default=None)
    p_report.add_argument("--actor", default="cli")
    p_report.add_argument("--role", default="admin")

    p_serve = sub.add_parser("serve", help="Run local Uvicorn server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = get_settings()
    overrides: dict[str, object] = {}
    if args.db:
        overrides["db_path"] = args.db.resolve()
    if args.vault:
        overrides["vault_dir"] = args.vault.resolve()
    if overrides:
        from dataclasses import replace
        cfg = replace(cfg, **overrides)
    db = Database(cfg)

    try:
        if args.command == "init-db":
            db.init_schema()
            print(f"Schema initialised: {db.path}")
        elif args.command == "create-user":
            import os
            password = os.environ.get(args.password_env, "")
            if not password:
                print(f"Set {args.password_env} before running create-user", file=sys.stderr)
                return 2
            user = create_user(db, username=args.username, password=password,
                               role=args.role, display_name=args.display_name,
                               actor=args.username + "-bootstrap", actor_role="system")
            print(f"Created user {user['username']} ({user['role']})")
        elif args.command == "list-cases":
            cases = list_cases(db)
            if not cases:
                print("No cases recorded")
            for c in cases:
                print(f"{c['id']} | {c['status']:6} | {c['lead_investigator']} | {c['title']}")
        elif args.command == "verify":
            actor = {"username": args.actor, "role": args.role}
            item = get_evidence(db, args.evidence_id, actor=actor, log_view=False)
            if item is None:
                raise EvidenceError("Evidence not found")
            result = verify_integrity(db, args.evidence_id, actor=actor)
            chk = result["last_check"]
            print(f"{args.evidence_id} | {chk['result']} | expected={chk['expected_sha256']} | observed={chk['observed_sha256'] or 'MISSING'}")
            return 0 if chk["result"] == "INTACT" else 1
        elif args.command == "report":
            actor = {"username": args.actor, "role": args.role}
            result = generate_report(db, args.case_id, actor, output_dir=args.output_dir)
            for fmt, path in result["files"].items():
                print(f"{fmt.upper()}: {path}")
        elif args.command == "serve":
            import uvicorn
            from .web import create_app
            app = create_app(cfg)
            uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    except (AuthError, CaseError, EvidenceError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
