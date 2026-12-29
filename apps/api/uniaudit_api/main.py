"""Application FastAPI UniAudit : /api/v1, en-têtes de sécurité, CORS strict, erreurs uniformes."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text

from .config import get_settings
from .db import get_engine
from .routes import assets, audits, auth, controls, findings, organizations, reports

log = logging.getLogger("uniaudit.api")
API = "/api/v1"
MAX_BODY = 1024 * 1024
MAX_UPLOAD = 31 * 1024 * 1024  # vérification d'un rapport PDF
SPA_CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; "
           "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not get_settings().inline_worker:
        yield
        return
    from uniaudit_worker import inline

    inline.start()
    try:
        yield
    finally:
        inline.stop()


def mount_web(app: FastAPI, root: Path) -> None:
    """Sert l'interface compilée ; toute route inconnue hors /api renvoie index.html (routage côté client)."""
    root = root.resolve()

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def web(path: str):
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, {"error": "not_found", "message": "introuvable"})
        target = (root / path).resolve()
        if path and target.is_relative_to(root) and target.is_file():
            immutable = path.startswith("assets/")  # noms de fichiers empreintés par Vite
            return FileResponse(target, headers={
                "Cache-Control": "public, max-age=31536000, immutable" if immutable else "no-cache"})
        if path.startswith("assets/"):
            raise HTTPException(404, {"error": "not_found", "message": "introuvable"})
        return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="UniAudit API", version="1.0.0", docs_url=f"{API}/docs" if s.env != "prod" else None,
                  redoc_url=None, openapi_url=f"{API}/openapi.json" if s.env != "prod" else None, lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=s.frontend_origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-CSRF-Token", "X-Organization-Id"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            length = request.headers.get("content-length", "")
            limit = MAX_UPLOAD if request.url.path == f"{API}/reports/verify" else MAX_BODY
            if "transfer-encoding" in request.headers or (length.isdecimal() and int(length) > limit):
                return JSONResponse({"error": "too_large", "message": "requête trop volumineuse"}, status_code=413)
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not request.url.path.startswith("/api"):
            h["Content-Security-Policy"] = SPA_CSP
        else:
            h["Cache-Control"] = "no-store"
        if request.url.path.startswith("/api") and not request.url.path.endswith("/docs"):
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
    if s.web_dir:
        mount_web(app, s.web_dir)
    return app


app = create_app()
