"""Parcours de connexion sur une application simulée (vulnérable / corrigée)."""
from __future__ import annotations

import secrets

import httpx
import pytest
from fakes import install_fake_site
from uniaudit_connectors import auth_flow
from uniaudit_engine.connector import ExecutionOptions, Target
from uniaudit_engine.result import Status
from uniaudit_engine.runner import run_target

FORM = ('<form method="post" action="/login"><input type="hidden" name="csrf" value="{csrf}">'
        '<input name="email" type="email"><input name="password" type="password"></form>')


class FakeApp:
    def __init__(self, secure: bool):
        self.secure = secure
        self.sessions: set[str] = set()
        self.failures = 0
        self.requests = 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests += 1
        sid = req.headers.get("cookie", "").partition("sid=")[2].split(";")[0]
        path = req.url.path
        if path == "/login" and req.method == "GET":
            headers = {} if sid else {"set-cookie": f"sid={secrets.token_hex(8)}; Path=/; HttpOnly"}
            return httpx.Response(200, text=FORM.format(csrf=secrets.token_hex(12)), headers=headers)
        if path == "/login" and req.method == "POST":
            data = dict(x.split("=", 1) for x in req.content.decode().split("&"))
            email = httpx.QueryParams(req.content.decode()).get("email")
            pwd = httpx.QueryParams(req.content.decode()).get("password")
            assert data
            if self.secure and self.failures >= 5:
                return httpx.Response(429, text="Trop de tentatives, réessayez dans 15 minutes")
            if email == "test@site.test" and pwd == "Correct-Horse-1":
                new = secrets.token_hex(8) if self.secure else (sid or secrets.token_hex(8))
                self.sessions.add(new)
                return httpx.Response(302, headers={"location": "/compte", "set-cookie": f"sid={new}; Path=/"})
            self.failures += 1
            if not self.secure and email == "test@site.test":
                return httpx.Response(200, text="Mot de passe incorrect")
            if not self.secure:
                return httpx.Response(200, text="Compte inconnu")
            return httpx.Response(200, text="Identifiant ou mot de passe incorrect")
        if path == "/compte":
            if sid in self.sessions:
                return httpx.Response(200, text="Mon compte")
            return httpx.Response(302, headers={"location": "/login"})
        if path == "/logout":
            if self.secure:
                self.sessions.discard(sid)
            return httpx.Response(302, headers={"location": "/"}, )
        return httpx.Response(200, text="<html></html>")


@pytest.fixture
def app(monkeypatch, request):
    fake = FakeApp(secure=request.param)
    install_fake_site(monkeypatch, True)
    monkeypatch.setattr(auth_flow, "_client", lambda ctx: httpx.Client(
        transport=httpx.MockTransport(fake), base_url="https://site.test", follow_redirects=True))
    return fake


ACCESS = {"test_account": {"username": "test@site.test", "password": "Correct-Horse-1", "login_url": "/login",
                           "protected_url": "/compte", "logout_url": "/logout"}}


@pytest.mark.parametrize("app,expected", [(True, Status.COMPLIANT), (False, Status.NON_COMPLIANT)],
                         indirect=["app"])
@pytest.mark.parametrize("control_id", ["AUTH-03", "AUTH-04", "AUTH-05", "AUTH-06"])
def test_auth_controls(app, library, control_id, expected):
    target = Target("web", "https://site.test", access=ACCESS)
    [r] = run_target(target, [library.controls[control_id]], library, options=ExecutionOptions(request_delay_s=0))
    assert r.status == expected, (r.message, r.observed_value)


@pytest.mark.parametrize("app", [False], indirect=True)
def test_rate_limit_never_exceeds_ten_failures(app, library):
    target = Target("web", "https://site.test", access=ACCESS)
    controls = [library.controls[c] for c in ("AUTH-04", "AUTH-03")]
    run_target(target, controls, library, options=ExecutionOptions(request_delay_s=0, max_login_attempts=50))
    assert app.failures <= 10
