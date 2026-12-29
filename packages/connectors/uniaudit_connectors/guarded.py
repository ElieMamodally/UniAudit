"""Client HTTP sortant protégé : l'adresse validée par la garde SSRF est celle qui est contactée.

Vérifier un nom puis laisser la bibliothèque HTTP le résoudre une seconde fois ouvre une fenêtre
de DNS rebinding. Ici la résolution, le contrôle et la connexion portent sur la même adresse IP ;
le nom d'hôte reste utilisé pour l'en-tête Host, le SNI et la vérification du certificat.
La taille des réponses est plafonnée (mémoire du worker).
"""
from __future__ import annotations

import socket
from collections.abc import Callable, Iterable, Iterator

import httpcore
import httpx
from uniaudit_engine.network_guard import BlockedTarget, check_host

MAX_BODY = 3_000_000  # octets reçus sur le réseau
MAX_ENCODED_BODY = 200_000  # réponse compressée malgré « identity » : borne la décompression

Guard = Callable[[str, int], list[str]]


def connect_pinned(host: str, port: int, ips: Iterable[str], timeout: float | None = 10.0) -> socket.socket:
    """Connexion TCP vers la première adresse joignable parmi celles déjà validées."""
    error: OSError | None = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout=timeout)
        except OSError as exc:
            error = exc
    raise error or OSError(f"aucune adresse pour {host}")


class _PinnedBackend(httpcore.SyncBackend):
    def __init__(self, guard: Guard):
        self._guard = guard

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        error: Exception | None = None
        for ip in self._guard(host, port):
            try:
                return super().connect_tcp(ip, port, timeout, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                error = exc
        raise error or httpcore.ConnectError(f"aucune adresse pour {host}")

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise BlockedTarget("socket locale interdite")


class _CappedStream(httpx.SyncByteStream):
    def __init__(self, stream: httpx.SyncByteStream, limit: int):
        self._stream, self._limit = stream, limit

    def __iter__(self) -> Iterator[bytes]:
        left = self._limit
        for chunk in self._stream:
            yield chunk[:left]
            left -= len(chunk)
            if left <= 0:
                return

    def close(self) -> None:
        self._stream.close()


class GuardedTransport(httpx.HTTPTransport):
    def __init__(self, guard: Guard, verify: bool = True):
        super().__init__(verify=verify, trust_env=False)
        self._pool._network_backend = _PinnedBackend(guard)  # type: ignore[attr-defined]

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = super().handle_request(request)
        encoded = r.headers.get("content-encoding", "identity").lower() != "identity"
        assert isinstance(r.stream, httpx.SyncByteStream)
        r.stream = _CappedStream(r.stream, MAX_ENCODED_BODY if encoded else MAX_BODY)
        return r


def guarded_client(allowed_cidrs: Iterable[str] = (), *, guard: Guard | None = None, verify: bool = True,
                   timeout: float = 10.0, follow_redirects: bool = False, user_agent: str = "UniAudit",
                   **kw) -> httpx.Client:
    cidrs = tuple(allowed_cidrs)
    g = guard or (lambda host, port: check_host(host, cidrs, port))
    # trust_env=False : ni proxy ni .netrc de l'environnement, qui contourneraient la garde
    return httpx.Client(transport=GuardedTransport(g, verify), timeout=timeout, trust_env=False,
                        follow_redirects=follow_redirects,
                        headers={"User-Agent": user_agent, "Accept-Encoding": "identity"}, **kw)
