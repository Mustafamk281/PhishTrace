
"""API layer (architecture layer 2): HTTP endpoints, authentication, CSRF, safe errors.

Run: python run.py
(or: uvicorn app.main:create_app --factory --port 8000)
"""

from __future__ import annotations

import json
import secrets
from typing import Optional

from fastapi import Depends, FastAPI, File, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import schemas, security
from .config import APP_NAME, BASE_DIR, ENGINE_VERSION, Settings
from .engine.report import render_html
from .errors import AppError, AuthRequired, CsrfFailed, FileTooLarge, RateLimited
from .services import Service


STATIC_DIR = BASE_DIR / "static"

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

CSRF_EXEMPT = {"/api/auth/login"}

PASSWORD_CHANGE_ALLOWED = {
    "/api/auth/me",
    "/api/auth/change-password",
    "/api/auth/logout"
}


def create_app(settings: Settings | None = None) -> FastAPI:

    settings = settings or Settings()

    svc = Service(settings)

    first_run = svc.bootstrap()

    if first_run:

        print("\n" + "=" * 70)

        print(
            " PhishTrace first run — accounts created "
            "(change passwords at first login):"
        )

        for role, pw in first_run.items():

            print(
                f"   {role:8s} username={role:8s} password={pw}"
            )

        print(
            f" Also saved to: "
            f"{settings.data_dir / 'FIRST_RUN_CREDENTIALS.txt'}"
        )

        print("=" * 70 + "\n")

    app = FastAPI(
        title=APP_NAME,
        version=ENGINE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None
    )

    app.state.svc = svc

    # Middleware

    @app.middleware("http")
    async def guard(request: Request, call_next):

        cl = request.headers.get("content-length")

        if (
            cl
            and cl.isdigit()
            and int(cl) > settings.max_upload_bytes + 64 * 1024
        ):

            resp = JSONResponse(
                FileTooLarge().to_dict(),
                status_code=413
            )

            svc.audit(
                "case.reject",
                "rejected",
                None,
                ip=_ip(request),
                details={
                    "code": "E_FILE_TOO_LARGE",
                    "content_length": int(cl),
                    "path": request.url.path
                }
            )

        else:

            resp = await call_next(request)

        for k, v in security.SECURITY_HEADERS.items():

            resp.headers.setdefault(k, v)

        if request.url.path.startswith("/api/"):

            resp.headers["Cache-Control"] = "no-store"

        return resp

    # Error handlers

    @app.exception_handler(AppError)
    async def app_error(request: Request, exc: AppError):

        if isinstance(exc, RateLimited):

            svc.audit(
                "rate.limited",
                "denied",
                getattr(request.state, "user", None),
                ip=_ip(request),
                details={
                    "path": request.url.path
                }
            )

        return JSONResponse(
            exc.to_dict(),
            status_code=exc.status
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(
        request: Request,
        exc: RequestValidationError
    ):

        fields = sorted({
            ".".join(
                str(p) for p in e.get("loc", [])[1:]
            ) or "body"
            for e in exc.errors()
        })

        return JSONResponse(
            {
                "error": {
                    "code": "E_VALIDATION",
                    "message": "Invalid input.",
                    "fields": fields[:10]
                }
            },
            status_code=422
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(
        request: Request,
        exc: StarletteHTTPException
    ):

        code = {
            404: "E_NOT_FOUND",
            405: "E_METHOD_NOT_ALLOWED"
        }.get(
            exc.status_code,
            "E_BAD_REQUEST"
        )

        msg = {
            404: "Not found.",
            405: "Method not allowed."
        }.get(
            exc.status_code,
            "Bad request."
        )

        return JSONResponse(
            {
                "error": {
                    "code": code,
                    "message": msg
                }
            },
            status_code=exc.status_code
        )

    @app.exception_handler(Exception)
    async def internal_error(
        request: Request,
        exc: Exception
    ):

        ref = secrets.token_hex(6)

        svc.audit(
            "error.internal",
            "failure",
            getattr(request.state, "user", None),
            ip=_ip(request),
            details={
                "ref": ref,
                "path": request.url.path,
                "type": type(exc).__name__
            }
        )

        return JSONResponse(
            {
                "error": {
                    "code": "E_INTERNAL",
                    "message": "An internal error occurred.",
                    "ref": ref
                }
            },
            status_code=500
        )

    # Authentication dependencies

    def ctx(request: Request) -> dict:

        token = request.cookies.get(
            security.SESSION_COOKIE
        )

        user, sess = svc.session_user(token)

        request.state.user = user

        if (
            user
            and request.method in STATE_CHANGING
            and request.url.path not in CSRF_EXEMPT
        ):

            try:

                security.check_csrf(
                    sess,
                    request.headers.get(
                        security.CSRF_HEADER
                    )
                )

            except CsrfFailed:

                svc.audit(
                    "csrf.failed",
                    "denied",
                    user,
                    ip=_ip(request),
                    details={
                        "path": request.url.path
                    }
                )

                raise

        return {
            "user": user,
            "session": sess,
            "token": token,
            "ip": _ip(request)
        }

    def authed(
        request: Request,
        c: dict = Depends(ctx)
    ) -> dict:

        if not c["user"]:

            raise AuthRequired()

        if (
            c["user"]["must_change_password"]
            and request.url.path not in PASSWORD_CHANGE_ALLOWED
        ):

            raise AppError(
                "You must change your password before continuing.",
                code="E_PASSWORD_CHANGE_REQUIRED",
                status=403
            )

        return c

    # Authentication endpoints

    @app.post("/api/auth/login")
    def login(
        body: schemas.LoginIn,
        request: Request
    ):

        token, csrf, user = svc.login(
            body.username,
            body.password,
            _ip(request)
        )

        resp = JSONResponse({
            "user": user,
            "csrf_token": csrf
        })

        resp.set_cookie(
            security.SESSION_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=settings.cookie_secure,
            path="/",
            max_age=settings.session_absolute_hours * 3600
        )

        return resp

    @app.post("/api/auth/logout")
    def logout(c: dict = Depends(authed)):

        svc.logout(
            c["token"],
            c["user"],
            c["ip"]
        )

        resp = JSONResponse({"ok": True})

        resp.delete_cookie(
            security.SESSION_COOKIE,
            path="/"
        )

        return resp

    @app.get("/api/auth/me")
    def me(c: dict = Depends(authed)):

        return {
            "user": c["user"],
            "csrf_token": c["session"]["csrf_token"],
            "limits": {
                "max_upload_bytes": settings.max_upload_bytes
            }
        }

    @app.post("/api/auth/change-password")
    def change_password(
        body: schemas.ChangePasswordIn,
        c: dict = Depends(authed)
    ):

        svc.change_password(
            c["user"],
            body.old_password,
            body.new_password,
            c["ip"]
        )

        return {"ok": True}

    # Case investigation endpoints

    @app.post("/api/cases", status_code=201)
    async def upload(
        file: UploadFile = File(...),
        c: dict = Depends(authed)
    ):

        data = await file.read(
            settings.max_upload_bytes + 1
        )

        result = svc.submit(
            c["user"],
            file.filename or "",
            data,
            c["ip"]
        )

        return JSONResponse(
            result,
            status_code=200 if result["duplicate"] else 201
        )

    @app.get("/api/cases")
    def list_cases(
        c: dict = Depends(authed),

        verdict: Optional[str] = Query(
            None,
            pattern="^(clean|suspicious|phishing)$"
        ),

        severity: Optional[str] = Query(
            None,
            pattern="^(info|low|medium|high)$"
        ),

        triage: Optional[str] = Query(
            None,
            pattern="^(open|confirmed_phishing|false_positive|closed)$"
        ),

        q: Optional[str] = Query(
            None,
            max_length=100
        ),

        limit: int = Query(
            50,
            ge=1,
            le=200
        ),

        offset: int = Query(
            0,
            ge=0,
            le=100000
        )
    ):

        return svc.list_cases(
            c["user"],
            c["ip"],
            verdict=verdict,
            severity=severity,
            triage=triage,
            q=q,
            limit=limit,
            offset=offset
        )

    @app.get("/api/stats")
    def stats(c: dict = Depends(authed)):

        return svc.stats(
            c["user"],
            c["ip"]
        )

    # Machine learning performance dashboard

    @app.get("/api/ml/performance")
    def ml_performance(c: dict = Depends(authed)):

        svc.authorize(
            c["user"],
            ("admin", "analyst"),
            action="ml.performance.read",
            ip=c["ip"]
        )

        from .engine.ml_performance import get_performance

        result = get_performance()

        svc.audit(
            "ml.performance.read",
            "success",
            c["user"],
            ip=c["ip"]
        )

        return result

    # Complete case information

    @app.get("/api/cases/{case_id}")
    def case_full(
        case_id: str,
        c: dict = Depends(authed)
    ):

        return svc.case_full(
            c["user"],
            case_id,
            c["ip"]
        )

    # IOC extraction, export and related-case correlation

    @app.get("/api/cases/{case_id}/iocs")
    def case_iocs(
        case_id: str,
        download: bool = False,
        c: dict = Depends(authed)
    ):

        from .ioc_service import get_case_iocs

        result = get_case_iocs(
            svc,
            c["user"],
            case_id,
            c["ip"],
            download
        )

        if download:

            return Response(
                json.dumps(
                    result,
                    indent=2,
                    ensure_ascii=False
                ),
                media_type="application/json",
                headers={
                    "Content-Disposition":
                        'attachment; filename="phishtrace_iocs.json"'
                }
            )

        return result

    # Case summary

    @app.get("/api/cases/{case_id}/summary")
    def case_summary(
        case_id: str,
        c: dict = Depends(authed)
    ):

        return svc.case_summary(
            c["user"],
            case_id,
            c["ip"]
        )

    @app.post("/api/cases/{case_id}/reanalyze")
    def reanalyze(
        case_id: str,
        c: dict = Depends(authed)
    ):

        return svc.reanalyze(
            c["user"],
            case_id,
            c["ip"]
        )

    @app.post(
        "/api/cases/{case_id}/notes",
        status_code=201
    )
    def add_note(
        case_id: str,
        body: schemas.NoteIn,
        c: dict = Depends(authed)
    ):

        return svc.add_note(
            c["user"],
            case_id,
            body.body,
            c["ip"]
        )

    @app.patch("/api/cases/{case_id}/status")
    def set_status(
        case_id: str,
        body: schemas.TriageIn,
        c: dict = Depends(authed)
    ):

        svc.set_triage(
            c["user"],
            case_id,
            body.triage_status,
            c["ip"]
        )

        return {"ok": True}

    @app.get("/api/cases/{case_id}/report")
    def report(
        case_id: str,
        format: str = Query(
            "json",
            pattern="^(json|html)$"
        ),
        c: dict = Depends(authed)
    ):

        rep = svc.export_report(
            c["user"],
            case_id,
            c["ip"],
            format
        )

        name = f"phishtrace_case_{case_id[:8]}"

        if format == "html":

            return HTMLResponse(
                render_html(rep),
                headers={
                    "Content-Disposition":
                        f'attachment; filename="{name}.html"',

                    "Content-Security-Policy":
                        "default-src 'none'; style-src 'unsafe-inline'"
                }
            )

        return Response(
            json.dumps(
                rep,
                indent=2,
                ensure_ascii=False
            ),
            media_type="application/json",
            headers={
                "Content-Disposition":
                    f'attachment; filename="{name}.json"'
            }
        )

    # Administrator endpoints

    @app.get("/api/admin/rules")
    def get_rules(c: dict = Depends(authed)):

        return svc.get_rules(
            c["user"],
            c["ip"]
        )

    @app.put("/api/admin/rules")
    def put_rules(
        body: schemas.RulesUpdateIn,
        c: dict = Depends(authed)
    ):

        return svc.update_rules(
            c["user"],
            body.changes,
            body.reason,
            body.confirm,
            c["ip"]
        )

    @app.get("/api/admin/users")
    def users(c: dict = Depends(authed)):

        return {
            "items": svc.list_users(
                c["user"],
                c["ip"]
            )
        }

    @app.post(
        "/api/admin/users",
        status_code=201
    )
    def create_user(
        body: schemas.UserCreateIn,
        c: dict = Depends(authed)
    ):

        return svc.create_user(
            c["user"],
            body.username,
            body.password,
            body.role,
            c["ip"]
        )

    @app.patch("/api/admin/users/{uid}")
    def update_user(
        uid: str,
        body: schemas.UserUpdateIn,
        c: dict = Depends(authed)
    ):

        svc.update_user(
            c["user"],
            uid,
            body.role,
            body.active,
            body.unlock,
            body.confirm,
            c["ip"]
        )

        return {"ok": True}

    @app.get("/api/admin/audit")
    def audit(
        c: dict = Depends(authed),

        action: Optional[str] = Query(
            None,
            max_length=40
        ),

        outcome: Optional[str] = Query(
            None,
            max_length=20
        ),

        actor: Optional[str] = Query(
            None,
            max_length=64
        ),

        target_id: Optional[str] = Query(
            None,
            max_length=64
        ),

        limit: int = Query(
            100,
            ge=1,
            le=500
        ),

        offset: int = Query(
            0,
            ge=0
        )
    ):

        return svc.audit_log(
            c["user"],
            c["ip"],
            action=action,
            outcome=outcome,
            actor=actor,
            target_id=target_id,
            limit=limit,
            offset=offset
        )

    @app.get("/api/admin/audit/verify")
    def audit_verify(c: dict = Depends(authed)):

        return svc.verify_audit(
            c["user"],
            c["ip"]
        )

    @app.post(
        "/api/admin/cases/{case_id}/purge-evidence"
    )
    def purge(
        case_id: str,
        body: schemas.PurgeIn,
        c: dict = Depends(authed)
    ):

        svc.purge_evidence(
            c["user"],
            case_id,
            body.confirm_case_id,
            body.reason,
            c["ip"]
        )

        return {"ok": True}

    @app.get("/api/admin/health")
    def health(c: dict = Depends(authed)):

        return svc.health(
            c["user"],
            c["ip"]
        )

    @app.get("/api/health")
    def liveness():

        return {
            "status": "ok",
            "app": APP_NAME,
            "engine_version": ENGINE_VERSION
        }

    # Frontend

    app.mount(
        "/static",
        StaticFiles(directory=STATIC_DIR),
        name="static"
    )

    @app.get("/", include_in_schema=False)
    def index():

        return FileResponse(
            STATIC_DIR / "index.html"
        )

    return app


def _ip(request: Request) -> str:

    return (
        request.client.host
        if request.client
        else "unknown"
    )


# The app is created by uvicorn using create_app as a factory.
# Importing this module does not initialize the live instance directory.
