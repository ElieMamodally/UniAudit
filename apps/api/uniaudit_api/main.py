"""Application FastAPI UniAudit : /api/v1, en-têtes de sécurité, CORS strict, erreurs uniformes."""
from __future__ import annotations

import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from .config import get_settings
from .db import get_engine
from .routes import assets, audits, auth, controls, findings, organizations, reports

log = logging.getLogger("uniaudit.api")
API = "/api/v1"


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="UniAudit API", version="1.0.0", docs_url=f"{API}/docs" if s.env != "prod" else None,
                  redoc_url=None, openapi_url=f"{API}/openapi.json" if s.env != "prod" else None)
    app.add_middleware(CORSMiddleware, allow_origins=[s.frontend_origin], allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-CSRF-Token", "X-Organization-Id"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cache-Control"] = "no-store"
        if not request.url.path.endswith("/docs"):
            h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if s.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException):
        detail = exc.detail if isinstance(exc.detail, dict) else {"error": str(exc.status_code),
                                                                   "message": str(exc.detail)}
        return JSONResponse(detail, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        errors = [{"field": ".".join(str(x) for x in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"error": "validation", "message": "données invalides", "fields": errors},
                            status_code=422)

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception):
        log.exception("erreur non gérée")  # le détail reste dans les journaux serveur
        return JSONResponse({"error": "internal", "message": "erreur interne"}, status_code=500)

    @app.get(f"{API}/health")
    def health():
        with get_engine().connect() as c:
            c.execute(text("select 1"))
        return {"status": "ok"}

    for r in (auth, organizations, assets, controls, audits, findings, reports):
        app.include_router(r.router, prefix=API)
    return app


app = create_app()
