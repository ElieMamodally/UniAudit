"""Cibles simulées pour tester chaque contrôle sans réseau : serveur Linux (réponses
canoniques par commande) et site web (httpx.MockTransport)."""
from __future__ import annotations

import re
import time
from collections.abc import Callable

import httpx
from uniaudit_connectors.command_guard import check_command
from uniaudit_connectors.http import HTTPConnector
from uniaudit_connectors.ssh_linux import SSHConnector
from uniaudit_connectors.tls import TLSConnector

ROOT_SSH = {"ssh_readonly": {"username": "audit", "mode": "fake"}}


def install_fake_ssh(monkeypatch, responses: list[tuple[str, str]]) -> list[str]:
    """responses : liste (regex sur la commande, sortie standard). Renvoie l'historique des commandes."""
    history: list[str] = []

    def connect(self):
        self.client = None
        self.mode = "fake"

    def run(self, command: str):
        check_command(command)  # toute commande réelle doit passer le garde-fou
        history.append(command)
        for pattern, out in responses:
            if re.search(pattern, command):
                return 0, out, ""
        return 0, "", ""

    monkeypatch.setattr(SSHConnector, "connect", connect)
    monkeypatch.setattr(SSHConnector, "run", run)
    return history


def days_ago(n: int) -> str:
    return str(int(time.time() - n * 86400))


# ---------------------------------------------------------------------------
GOOD_HTML = """<html><head><meta name="generator" content="WordPress 6.8.1"></head>
<body><a href="/mentions-legales">Mentions légales</a> <a href="/confidentialite">Politique de confidentialité</a>
</body></html>"""
BAD_HTML = """<html><head><meta name="generator" content="WordPress 5.2.4"></head><body>Bienvenue</body></html>"""
GOOD_LOGIN = """<form method="post" action="/login"><input type="hidden" name="csrf_token" value="0123456789abcdef0123">
<input name="email" type="email"><input name="password" type="password"></form>"""
BAD_LOGIN = ('<form method="get" action="http://site.test/login"><input name="email">'
             '<input name="password" type="password"></form>')


def site_handler(good: bool) -> Callable[[httpx.Request], httpx.Response]:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.url.scheme == "http":
            if good:
                return httpx.Response(301, headers={"location": f"https://{req.url.host}{path}"})
            return httpx.Response(200, text=BAD_HTML)
        if req.method == "OPTIONS":
            allow = "GET, HEAD, POST" if good else "GET, POST, PUT, DELETE, TRACE"
            return httpx.Response(200, headers={"allow": allow})
        if req.method == "TRACE":
            return httpx.Response(405 if good else 200, text="")
        if path == "/":
            headers = [("server", "nginx")] if good else [("server", "nginx/1.18.0"), ("x-powered-by", "PHP/7.4.3")]
            if good:
                headers += [("strict-transport-security", "max-age=31536000"), ("x-content-type-options", "nosniff"),
                            ("x-frame-options", "DENY"), ("content-security-policy", "default-src 'self'"),
                            ("set-cookie", "sess=abc; Path=/; Secure; HttpOnly; SameSite=Lax")]
            else:
                headers += [("x-frame-options", "DENY"), ("set-cookie", "sess=abc; Path=/"),
                            ("set-cookie", "_ga=GA1.2.3; Path=/")]
            return httpx.Response(200, headers=headers, text=GOOD_HTML if good else BAD_HTML)
        if path == "/login":
            return httpx.Response(200, text=GOOD_LOGIN if good else BAD_LOGIN)
        if not good and path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        if not good and path == "/uploads/":
            return httpx.Response(200, text="<html><title>Index of /uploads</title></html>")
        if not good:
            return httpx.Response(404, text="Traceback (most recent call last):\n  File app.py")
        return httpx.Response(404, text="Page introuvable")

    return handler


def install_fake_site(monkeypatch, good: bool) -> None:
    transport = httpx.MockTransport(site_handler(good))

    def connect(self):
        self.base = "https://site.test"
        self.verify = True
        self.client = httpx.Client(transport=transport, follow_redirects=False)
        self.count = 0

    monkeypatch.setattr(HTTPConnector, "connect", connect)
    monkeypatch.setattr(HTTPConnector, "_guard_url", lambda self, url: None)


def install_fake_tls(monkeypatch, good: bool) -> None:
    scan = {
        "host": "site.test", "port": 443, "ip": "203.0.113.10",
        "protocols": {"SSLv2": [], "SSLv3": [], "TLSv1.0": [] if good else ["TLS_RSA_WITH_AES_128_CBC_SHA"],
                      "TLSv1.1": [], "TLSv1.2": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"] +
                      ([] if good else ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA"]),
                      "TLSv1.3": ["TLS_AES_128_GCM_SHA256"]},
        "cert": {"subject": "CN=site.test", "issuer": "CN=R11,O=Let's Encrypt", "not_after": "2027-03-01",
                 "days_left": 80 if good else 9, "hostname_match": True, "trusted": good,
                 "validation_errors": [] if good else ["unable to get local issuer certificate"],
                 "received_chain_length": 2 if good else 1, "received_chain_valid_order": True,
                 "self_signed": False},
    }

    def connect(self):
        self.host, self.port, self.ips = "site.test", 443, ["203.0.113.10"]

    monkeypatch.setattr(TLSConnector, "connect", connect)
    monkeypatch.setattr(TLSConnector, "run_scan", lambda self: scan)
