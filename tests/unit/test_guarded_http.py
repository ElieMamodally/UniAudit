"""Client sortant : connexion à l'adresse validée, taille bornée, aucune seconde résolution DNS."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from uniaudit_connectors import guarded
from uniaudit_connectors.guarded import guarded_client
from uniaudit_engine.network_guard import BlockedTarget


@pytest.fixture
def server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (self.headers["Host"].encode() if self.path == "/" else b"x" * 5000)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_port
    s.shutdown()


def test_connects_to_validated_ip_only(server):
    calls = []

    def guard(host, port):
        calls.append((host, port))
        return ["127.0.0.1"]

    # Le nom n'existe pas : la requête ne peut aboutir que par l'adresse renvoyée par la garde
    with guarded_client(guard=guard) as c:
        r = c.get(f"http://rebind.invalid:{server}/")
    assert r.text == f"rebind.invalid:{server}"
    assert calls == [("rebind.invalid", server)]


def test_blocks_private_targets(server):
    with guarded_client() as c, pytest.raises(BlockedTarget):
        c.get(f"http://127.0.0.1:{server}/")


def test_response_size_is_capped(server, monkeypatch):
    monkeypatch.setattr(guarded, "MAX_BODY", 1000)
    with guarded_client(["127.0.0.0/8"]) as c:
        assert len(c.get(f"http://127.0.0.1:{server}/gros").content) == 1000


def test_environment_proxy_is_ignored(server, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    with guarded_client(["127.0.0.0/8"]) as c:
        assert c.get(f"http://127.0.0.1:{server}/").status_code == 200
