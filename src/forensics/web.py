"""FastAPI application: JSON REST API + server-rendered Jinja2 HTML UI."""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import base64
import binascii
import logging
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import __version__
from .auth import (
    CSRF_COOKIE,
    ROLES,
    SESSION_COOKIE,
    AuthError,
    audit_action,
    authenticate,
    create_user,
    get_optional_session,
    issue_session,
    list_users,
    require_admin,
    require_auth,
    require_investigator,
)
from .cases import (
    CaseError,
    create_case,
    get_case,
    list_cases,
    update_case_details,
    update_case_status,
)
from .config import Settings, get_settings
from .custody import CustodyError, list_custody, record_transfer
from .db import Database
from .evidence import (
    EvidenceError,
    create_working_copy,
    get_evidence,
    import_evidence,
    list_access_history,
    list_evidence,
    log_denied_modification,
    read_evidence_bytes,
    verify_integrity,
)
from .notes import NoteError, add_note, list_notes
from .reports import (
    build_report_data,
    generate_report,
    render_html,
    render_json,
    render_markdown,
)
from .schemas import (
    CaseCreateRequest,
    CaseStatusRequest,
    CaseUpdateRequest,
    CustodyCreateRequest,
    EvidenceImportRequest,
    IntegrityVerifyRequest,
    LoginRequest,
    NoteCreateRequest,
    UserCreateRequest,
    WorkingCopyRequest,
)
from .security import SecurityError, SessionManager

logger = logging.getLogger("forensics.web")
TEMPLATES_DIR = Path(__file__).resolve().with_name("templates")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg)
    db.init_schema()
    sessions = SessionManager(cfg.secret_key, cfg.session_ttl_seconds)

    app = FastAPI(
        title="Mirage Digital Forensics Investigation Workbench",
        version=__version__,
        description="Synthetic training platform for forensic evidence integrity and chain of custody.",
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.sessions = sessions
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.state.templates = templates

    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if cfg.ephemeral_secret:
        logger.warning("FORENSICS_SECRET_KEY unset: using ephemeral signing key; sessions invalidate on restart")

    # ------------------------------------------------------------------ helpers
    async def _guard(request: Request, *allowed_roles: str) -> tuple[dict[str, Any] | None, Response | None]:
        ctx = await get_optional_session(request)
        if ctx is None:
            return None, RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        user = ctx["user"]
        if user["role"] not in allowed_roles:
            return None, _error_page(request, 403, "Insufficient permissions for this action")
        if ctx["from_cookie"] and request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            supplied = request.headers.get("x-csrf-token", "")
            if not supplied and "application/x-www-form-urlencoded" in request.headers.get("content-type", ""):
                form = await request.form()
                supplied = str(form.get("csrf_token", ""))
            if not supplied or not SessionManager.constant_time_equal(supplied, ctx["csrf_token"]):
                return None, _error_page(request, 403, "Invalid or missing CSRF token")
        return ctx, None

    def _view(request: Request, template: str, ctx: dict[str, Any] | None,
              status_code: int = 200, **extra: Any) -> HTMLResponse:
        base = {
            "request": request,
            "user": ctx["user"] if ctx else None,
            "csrf_token": ctx["csrf_token"] if ctx else "",
            "is_admin": bool(ctx and ctx["user"]["role"] == "admin"),
            "can_write": bool(ctx and ctx["user"]["role"] in ("admin", "investigator")),
        }
        base.update(extra)
        return templates.TemplateResponse(request=request, name=template, context=base, status_code=status_code)

    def _error_page(request: Request, code: int, message: str) -> HTMLResponse:
        return _view(request, "error.html", None, status_code=code,
                     error_code=code, error_message=message)

    def _redirect(path: str, msg: str = "", kind: str = "ok") -> RedirectResponse:
        url = f"{path}?{urlencode({'msg': msg, 'kind': kind})}" if msg else path
        return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)

    def _report_response(case_id: str, fmt: str, actor: dict[str, Any]) -> Response:
        formats = {
            "md": ("text/markdown; charset=utf-8", "md", render_markdown),
            "html": ("text/html; charset=utf-8", "html", render_html),
            "json": ("application/json", "json", render_json),
        }
        if fmt not in formats:
            raise HTTPException(status_code=404, detail="Unknown report format")
        media, ext, renderer = formats[fmt]
        generated = generate_report(db, case_id, actor)
        return Response(
            content=renderer(generated["data"]),
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.{ext}"'},
        )

    # --------------------------------------------------------------- exception handlers
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail},
                                headers=exc.headers or {})
        return _error_page(request, exc.status_code, str(exc.detail))

    for exc_type, code in (
        (CaseError, 400), (EvidenceError, 400), (CustodyError, 400),
        (NoteError, 400), (AuthError, 400), (SecurityError, 400),
    ):
        def _make_handler(status_code: int):
            async def handler(request: Request, exc: Exception):
                logger.info("Handled %s: %s", type(exc).__name__, exc)
                if request.url.path.startswith("/api/"):
                    return JSONResponse(status_code=status_code, content={"detail": str(exc)})
                return _error_page(request, status_code, str(exc))
            return handler
        app.add_exception_handler(exc_type, _make_handler(code))  # type: ignore[arg-type]

    @app.exception_handler(ValueError)
    async def value_error_handler(request: Request, exc: ValueError):
        logger.info("Validation error: %s", exc)
        if request.url.path.startswith("/api/"):
            return JSONResponse(status_code=400, content={"detail": str(exc)})
        return _error_page(request, 400, str(exc))

    # -------------------------------------------------------------------- HTML UI
    @app.get("/", include_in_schema=False)
    async def index(request: Request):
        ctx = await get_optional_session(request)
        return RedirectResponse(url="/cases" if ctx else "/login", status_code=303)

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_page(request: Request):
        if await get_optional_session(request):
            return RedirectResponse(url="/cases", status_code=303)
        return _view(request, "login.html", None, error_message=request.query_params.get("err", ""))

    @app.post("/login", include_in_schema=False)
    async def login_submit(request: Request):
        form = await request.form()
        username = str(form.get("username", "")).strip()
        password = str(form.get("password", ""))
        user = authenticate(db, username, password)
        if not user:
            audit_action(db, actor=username or "anonymous", actor_role="none",
                         action="LOGIN_FAILED", target_type="user", target_id=username,
                         detail="invalid credentials")
            return _view(request, "login.html", None, error_message="Invalid username or password", status_code=401)  # type: ignore[return-value]
        token, csrf = issue_session(sessions, user)
        audit_action(db, actor=user, action="LOGIN_SUCCESS", target_type="user",
                     target_id=user["username"], detail="web session issued")
        resp = RedirectResponse(url="/cases", status_code=303)
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", max_age=cfg.session_ttl_seconds)
        resp.set_cookie(CSRF_COOKIE, csrf, httponly=False, samesite="lax", max_age=cfg.session_ttl_seconds)
        return resp

    @app.post("/logout", include_in_schema=False)
    async def logout_submit(request: Request):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        audit_action(db, actor=ctx["user"], action="LOGOUT", target_type="user",
                     target_id=ctx["user"]["username"], detail="web session ended")
        out = RedirectResponse(url="/login", status_code=303)
        out.delete_cookie(SESSION_COOKIE)
        out.delete_cookie(CSRF_COOKIE)
        return out

    @app.get("/cases", response_class=HTMLResponse, include_in_schema=False)
    async def cases_page(request: Request):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        return _view(request, "cases.html", ctx, cases=list_cases(db),
                     msg=request.query_params.get("msg", ""), kind=request.query_params.get("kind", "ok"))

    @app.get("/cases/new", response_class=HTMLResponse, include_in_schema=False)
    async def case_new_page(request: Request):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        return _view(request, "case_new.html", ctx, error_message="")

    @app.post("/cases/new", include_in_schema=False)
    async def case_new_submit(request: Request):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        form = await request.form()
        try:
            case = create_case(
                db,
                case_id=str(form.get("case_id", "")).strip(),
                title=str(form.get("title", "")).strip(),
                description=str(form.get("description", "")).strip(),
                lead_investigator=str(form.get("lead_investigator", "")).strip(),
                actor=ctx["user"],
            )
        except CaseError as exc:
            return _view(request, "case_new.html", ctx, error_message=str(exc), status_code=400)  # type: ignore[return-value]
        return _redirect(f"/cases/{quote(case['id'])}", "Case created")

    @app.get("/cases/{case_id}", response_class=HTMLResponse, include_in_schema=False)
    async def case_detail_page(request: Request, case_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        try:
            case = get_case(db, case_id)
            if case is None:
                return _error_page(request, 404, "Case not found")
            evidence = list_evidence(db, case_id)
            custody = list_custody(db, case_id)
            notes = list_notes(db, case_id)
            timeline = build_report_data(db, case_id)["timeline"]
        except (CaseError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return _view(request, "case_detail.html", ctx, case=case, evidence=evidence,
                     custody=custody, notes=notes, timeline=timeline[-12:],
                     msg=request.query_params.get("msg", ""), kind=request.query_params.get("kind", "ok"))

    @app.post("/cases/{case_id}/status", include_in_schema=False)
    async def case_status_submit(request: Request, case_id: str):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        form = await request.form()
        try:
            update_case_status(db, case_id, str(form.get("status", "")).strip(),
                               actor=ctx["user"], reason=str(form.get("reason", "")))
        except (CaseError, ValueError) as exc:
            return _redirect(f"/cases/{quote(case_id)}", str(exc), "error")
        return _redirect(f"/cases/{quote(case_id)}", "Case status updated")

    @app.post("/cases/{case_id}/notes", include_in_schema=False)
    async def case_notes_submit(request: Request, case_id: str):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        form = await request.form()
        try:
            add_note(db, case_id=case_id, body=str(form.get("body", "")), actor=ctx["user"])
        except (NoteError, CaseError, ValueError) as exc:
            return _redirect(f"/cases/{quote(case_id)}", str(exc), "error")
        return _redirect(f"/cases/{quote(case_id)}", "Note added")

    @app.get("/cases/{case_id}/custody", response_class=HTMLResponse, include_in_schema=False)
    async def case_custody_page(request: Request, case_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        try:
            case = get_case(db, case_id)
            if case is None:
                return _error_page(request, 404, "Case not found")
            events = list_custody(db, case_id)
            evidence = list_evidence(db, case_id)
        except (CaseError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return _view(request, "custody.html", ctx, case=case, events=events, evidence=evidence,
                     msg=request.query_params.get("msg", ""), kind=request.query_params.get("kind", "ok"))

    @app.post("/cases/{case_id}/custody", include_in_schema=False)
    async def case_custody_submit(request: Request, case_id: str):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        form = await request.form()
        ev_id = str(form.get("evidence_id", "")).strip() or None
        try:
            record_transfer(
                db, case_id=case_id, evidence_id=ev_id, actor=ctx["user"],
                from_custodian=str(form.get("from_custodian", "")),
                to_custodian=str(form.get("to_custodian", "")),
                reason=str(form.get("reason", "")),
            )
        except (CustodyError, CaseError, ValueError) as exc:
            return _redirect(f"/cases/{quote(case_id)}/custody", str(exc), "error")
        return _redirect(f"/cases/{quote(case_id)}/custody", "Custody transfer appended")

    @app.get("/cases/{case_id}/timeline", response_class=HTMLResponse, include_in_schema=False)
    async def case_timeline_page(request: Request, case_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        try:
            case = get_case(db, case_id)
            if case is None:
                return _error_page(request, 404, "Case not found")
            data = build_report_data(db, case_id)
        except (CaseError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return _view(request, "timeline.html", ctx, case=case, timeline=data["timeline"],
                     access=data["access_history"], audit=data["audit"])

    @app.get("/cases/{case_id}/report", response_class=HTMLResponse, include_in_schema=False)
    async def case_report_page(request: Request, case_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        try:
            case = get_case(db, case_id)
            if case is None:
                return _error_page(request, 404, "Case not found")
            data = build_report_data(db, case_id)
        except (CaseError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return _view(request, "report.html", ctx, case=case, report=data)

    @app.get("/reports/{case_id}.{fmt}", include_in_schema=False)
    async def report_download(request: Request, case_id: str, fmt: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            if get_case(db, case_id) is None:
                return _error_page(request, 404, "Case not found")
            return _report_response(case_id, fmt, ctx["user"])
        except (CaseError, EvidenceError, ValueError) as exc:
            return _error_page(request, 400, str(exc))

    @app.get("/evidence", response_class=HTMLResponse, include_in_schema=False)
    async def evidence_list_page(request: Request, case_id: str | None = None):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        return _view(request, "evidence_list.html", ctx, evidence=list_evidence(db, case_id),
                     cases=list_cases(db), selected_case=case_id or "",
                     msg=request.query_params.get("msg", ""), kind=request.query_params.get("kind", "ok"))

    @app.get("/evidence/new", response_class=HTMLResponse, include_in_schema=False)
    async def evidence_new_page(request: Request):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        return _view(request, "evidence_new.html", ctx, cases=list_cases(db), error_message="")

    @app.post("/evidence/new", include_in_schema=False)
    async def evidence_new_submit(request: Request):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        form = await request.form()
        upload = form.get("evidence_file")
        if upload is None or not hasattr(upload, "read"):
            return _view(request, "evidence_new.html", ctx, cases=list_cases(db),
                         error_message="A synthetic evidence file is required", status_code=400)  # type: ignore[return-value]
        content = await upload.read()
        try:
            item = import_evidence(
                db,
                case_id=str(form.get("case_id", "")).strip(),
                evidence_id=str(form.get("evidence_id", "")).strip(),
                filename=str(upload.filename or ""),
                category=str(form.get("category", "")).strip(),
                source_bytes=content,
                actor=ctx["user"],
                source_description=str(form.get("source_description", "")),
                acquisition_notes=str(form.get("acquisition_notes", "")),
            )
        except (EvidenceError, CaseError, SecurityError, ValueError) as exc:
            return _view(request, "evidence_new.html", ctx, cases=list_cases(db),
                         error_message=str(exc), status_code=400)  # type: ignore[return-value]
        return _redirect(f"/evidence/{quote(item['id'])}", "Original evidence acquired")

    @app.get("/evidence/{evidence_id}", response_class=HTMLResponse, include_in_schema=False)
    async def evidence_detail_page(request: Request, evidence_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            item = get_evidence(db, evidence_id, actor=ctx["user"], log_view=True)
            if item is None:
                return _error_page(request, 404, "Evidence not found")
            checks = db.fetchall(
                "SELECT * FROM integrity_checks WHERE evidence_id = ? ORDER BY checked_at DESC, id DESC",
                (evidence_id,),
            )
            access = db.fetchall(
                "SELECT * FROM evidence_access WHERE evidence_id = ? ORDER BY accessed_at DESC, id DESC LIMIT 20",
                (evidence_id,),
            )
        except (EvidenceError, SecurityError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return _view(request, "evidence_detail.html", ctx, item=item, checks=checks, access=access,
                     msg=request.query_params.get("msg", ""), kind=request.query_params.get("kind", "ok"))

    @app.post("/evidence/{evidence_id}/verify", include_in_schema=False)
    async def evidence_verify_submit(request: Request, evidence_id: str):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            result = verify_integrity(db, evidence_id, actor=ctx["user"])
        except (EvidenceError, SecurityError, ValueError) as exc:
            return _redirect(f"/evidence/{quote(evidence_id)}", str(exc), "error")
        return _redirect(f"/evidence/{quote(evidence_id)}", f"Integrity check: {result['last_check']['result']}",
                         "ok" if result["last_check"]["result"] == "INTACT" else "error")

    @app.post("/evidence/{evidence_id}/working-copy", include_in_schema=False)
    async def evidence_working_copy_submit(request: Request, evidence_id: str):
        ctx, resp = await _guard(request, "admin", "investigator")
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            copy = create_working_copy(db, evidence_id=evidence_id, actor=ctx["user"])
        except (EvidenceError, SecurityError, ValueError) as exc:
            return _redirect(f"/evidence/{quote(evidence_id)}", str(exc), "error")
        return _redirect(f"/evidence/{quote(copy['id'])}", "Working copy created")

    @app.post("/evidence/{evidence_id}/download", include_in_schema=False)
    async def evidence_download_submit(request: Request, evidence_id: str):
        ctx, resp = await _guard(request, *ROLES)
        if resp:
            return resp
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            data, item = read_evidence_bytes(db, evidence_id, actor=ctx["user"])
        except (EvidenceError, SecurityError, ValueError) as exc:
            return _error_page(request, 400, str(exc))
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{item["filename"]}"'},
        )

    # --------------------------------------------------------------------- JSON API
    @app.get("/api/health")
    async def api_health():
        return {"status": "ok", "version": __version__, "database": "sqlite"}

    @app.post("/api/auth/login")
    async def api_login(payload: LoginRequest):
        user = authenticate(db, payload.username, payload.password)
        if not user:
            audit_action(db, actor=payload.username or "anonymous", actor_role="none",
                         action="LOGIN_FAILED", target_type="user", target_id=payload.username,
                         detail="api invalid credentials")
            raise HTTPException(status_code=401, detail="Invalid username or password")
        token, csrf = issue_session(sessions, user)
        audit_action(db, actor=user, action="LOGIN_SUCCESS", target_type="user",
                     target_id=user["username"], detail="api token issued")
        return {"access_token": token, "csrf_token": csrf, "token_type": "bearer", "user": user}  # nosec B105

    @app.post("/api/auth/logout", dependencies=[Depends(require_auth)])
    async def api_logout(ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        audit_action(db, actor=ctx["user"], action="LOGOUT", target_type="user",
                     target_id=ctx["user"]["username"], detail="api session ended")
        return {"status": "ok"}

    @app.get("/api/auth/me", dependencies=[Depends(require_auth)])
    async def api_me(ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return {"user": ctx["user"], "csrf_token": ctx["csrf_token"]}

    @app.get("/api/cases", dependencies=[Depends(require_auth)])
    async def api_list_cases():
        return {"cases": list_cases(db)}

    @app.post("/api/cases", status_code=201, dependencies=[Depends(require_investigator)])
    async def api_create_case(payload: CaseCreateRequest, ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return create_case(db, case_id=payload.case_id, title=payload.title,
                           description=payload.description,
                           lead_investigator=payload.lead_investigator, actor=ctx["user"])

    @app.get("/api/cases/{case_id}", dependencies=[Depends(require_auth)])
    async def api_get_case(case_id: str):
        case = get_case(db, case_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        return {"case": case, "evidence": list_evidence(db, case_id),
                "custody": list_custody(db, case_id), "notes": list_notes(db, case_id)}

    @app.patch("/api/cases/{case_id}", dependencies=[Depends(require_investigator)])
    async def api_update_case(case_id: str, payload: CaseUpdateRequest,
                              ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return update_case_details(db, case_id, actor=ctx["user"],
                                   title=payload.title, description=payload.description,
                                   lead_investigator=payload.lead_investigator)

    @app.post("/api/cases/{case_id}/status", dependencies=[Depends(require_investigator)])
    async def api_case_status(case_id: str, payload: CaseStatusRequest,
                              ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return update_case_status(db, case_id, payload.status, actor=ctx["user"], reason=payload.reason)

    @app.get("/api/cases/{case_id}/notes", dependencies=[Depends(require_auth)])
    async def api_list_notes(case_id: str):
        return {"notes": list_notes(db, case_id)}

    @app.post("/api/cases/{case_id}/notes", status_code=201, dependencies=[Depends(require_investigator)])
    async def api_add_note(case_id: str, payload: NoteCreateRequest,
                           ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return add_note(db, case_id=case_id, body=payload.body, actor=ctx["user"])

    @app.get("/api/cases/{case_id}/custody", dependencies=[Depends(require_auth)])
    async def api_case_custody(case_id: str):
        return {"custody": list_custody(db, case_id)}

    @app.get("/api/custody", dependencies=[Depends(require_auth)])
    async def api_all_custody(case_id: str | None = None):
        return {"custody": list_custody(db, case_id)}

    @app.post("/api/cases/{case_id}/custody", status_code=201, dependencies=[Depends(require_investigator)])
    async def api_add_custody(case_id: str, payload: CustodyCreateRequest,
                              ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        if payload.case_id != case_id:
            raise HTTPException(status_code=400, detail="case_id in body does not match URL")
        return record_transfer(db, case_id=case_id, evidence_id=payload.evidence_id,
                               from_custodian=payload.from_custodian,
                               to_custodian=payload.to_custodian, reason=payload.reason,
                               event_time=payload.event_time, actor=ctx["user"])

    @app.get("/api/cases/{case_id}/timeline", dependencies=[Depends(require_auth)])
    async def api_timeline(case_id: str):
        from .reports import build_timeline
        return {"timeline": build_timeline(db, case_id)}

    @app.get("/api/cases/{case_id}/report", dependencies=[Depends(require_auth)])
    async def api_report_data(case_id: str):
        return build_report_data(db, case_id)

    @app.get("/api/cases/{case_id}/report/{fmt}", dependencies=[Depends(require_auth)])
    async def api_report_download(case_id: str, fmt: str,
                                  ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            get_case(db, case_id)
            return _report_response(case_id, fmt, ctx["user"])
        except CaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/evidence", dependencies=[Depends(require_auth)])
    async def api_list_evidence(case_id: str | None = None):
        return {"evidence": list_evidence(db, case_id)}

    @app.post("/api/evidence", status_code=201, dependencies=[Depends(require_investigator)])
    async def api_import_evidence(payload: EvidenceImportRequest,
                                  ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        try:
            content = base64.b64decode(payload.content_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="content_b64 must be valid base64") from exc
        return import_evidence(
            db, case_id=payload.case_id, evidence_id=payload.evidence_id,
            filename=payload.filename, category=payload.category, source_bytes=content,
            actor=ctx["user"], acquisition_time=payload.acquisition_time,
            source_description=payload.source_description,
            acquisition_notes=payload.acquisition_notes,
        )

    @app.get("/api/evidence/{evidence_id}", dependencies=[Depends(require_auth)])
    async def api_get_evidence(evidence_id: str,
                               ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        item = get_evidence(db, evidence_id, actor=ctx["user"], log_view=True)
        if not item:
            raise HTTPException(status_code=404, detail="Evidence not found")
        return {"evidence": item,
                "checks": db.fetchall("SELECT * FROM integrity_checks WHERE evidence_id = ? ORDER BY id DESC", (evidence_id,)),
                "access": db.fetchall("SELECT * FROM evidence_access WHERE evidence_id = ? ORDER BY id DESC", (evidence_id,))}

    @app.post("/api/evidence/{evidence_id}/verify", dependencies=[Depends(require_investigator)])
    async def api_verify(evidence_id: str, payload: IntegrityVerifyRequest,
                         ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return verify_integrity(db, evidence_id, actor=ctx["user"], notes=payload.notes)

    @app.post("/api/evidence/{evidence_id}/working-copy", status_code=201,
              dependencies=[Depends(require_investigator)])
    async def api_working_copy(evidence_id: str, payload: WorkingCopyRequest,
                               ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return create_working_copy(db, evidence_id=evidence_id, actor=ctx["user"],
                                   new_evidence_id=payload.new_evidence_id,
                                   examination_notes=payload.examination_notes)

    @app.get("/api/evidence/{evidence_id}/download", dependencies=[Depends(require_auth)])
    async def api_download_evidence(evidence_id: str,
                                    ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        data, item = read_evidence_bytes(db, evidence_id, actor=ctx["user"])
        return Response(content=data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{item["filename"]}"'})

    @app.api_route("/api/evidence/{evidence_id}", methods=["PUT", "PATCH", "DELETE"],
                   dependencies=[Depends(require_investigator)])
    async def api_deny_evidence_mutation(request: Request, evidence_id: str,
                                         ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        log_denied_modification(db, evidence_id, ctx["user"], f"HTTP {request.method}")
        raise HTTPException(status_code=403, detail="Evidence records are immutable; use working copies")

    @app.get("/api/access", dependencies=[Depends(require_auth)])
    async def api_access(case_id: str | None = None):
        return {"access": list_access_history(db, case_id)}

    @app.get("/api/audit", dependencies=[Depends(require_admin)])
    async def api_audit(limit: int = 200):
        rows = db.fetchall("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))
        return {"audit": rows}

    @app.get("/api/users", dependencies=[Depends(require_admin)])
    async def api_list_users():
        return {"users": list_users(db)}

    @app.post("/api/users", status_code=201, dependencies=[Depends(require_admin)])
    async def api_create_user(payload: UserCreateRequest,
                              ctx: dict[str, Any] = Depends(get_optional_session)):
        if ctx is None:  # guarded by _guard/require_auth; explicit check, not assert
            raise RuntimeError("Authenticated context missing")
        return create_user(db, username=payload.username, password=payload.password,
                           role=payload.role, display_name=payload.display_name,
                           actor=ctx["user"])

    return app


app = create_app()
