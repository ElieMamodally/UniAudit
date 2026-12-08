"""Protection SSRF (CDC §10) : avant chaque connexion, le nom d'hôte est résolu et
toutes les adresses obtenues sont vérifiées. Sont bloqués : boucle locale, réseaux
privés, link-local (dont 169.254.169.254, métadonnées cloud), multicast, réservés.
Une liste blanche CIDR explicite (`allowed_cidrs`) est réservée au laboratoire.
La résolution est refaite à chaque exécution et à chaque redirection (DNS rebinding).
"""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


class BlockedTarget(PermissionError):
    pass


def _parse_cidrs(cidrs: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c and c.strip()]


def is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or not ip.is_global)


def resolve(host: str, port: int = 443) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BlockedTarget(f"résolution DNS impossible pour {host}") from exc
    return sorted({str(i[4][0]) for i in infos})


def check_host(host: str, allowed_cidrs: Iterable[str] = (), port: int = 443) -> list[str]:
    """Lève BlockedTarget si l'hôte pointe vers une adresse interdite. Renvoie les IP."""
    if not host:
        raise BlockedTarget("hôte vide")
    h = host.strip("[]").lower().rstrip(".")
    if h in METADATA_HOSTS or h == "localhost" or h.endswith(".localhost"):
        raise BlockedTarget(f"hôte interdit : {host}")
    allowed = _parse_cidrs(allowed_cidrs)
    ips = resolve(h, port)
    for raw in ips:
        ip = ipaddress.ip_address(raw.split("%")[0])
        if ip.is_link_local or ip.is_unspecified:
            # Métadonnées cloud (169.254.169.254) : jamais autorisées, même au laboratoire
            raise BlockedTarget(f"{host} résout vers {ip} (link-local/métadonnées) : interdit")
        if any(ip in net for net in allowed):
            continue
        if is_forbidden_ip(ip):
            raise BlockedTarget(f"{host} résout vers {ip}, adresse non publique (protection SSRF)")
    return ips
