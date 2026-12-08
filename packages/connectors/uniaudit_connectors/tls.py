"""Connecteur TLS (sslyze) : protocoles, suites, certificat et chaîne.

Un seul scan sslyze par cible et par exécution, partagé par WEB-03 à WEB-06.
L'adresse IP validée par la protection SSRF est imposée à sslyze (pas de
seconde résolution DNS exploitable pour un rebinding).
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from uniaudit_engine.connector import CheckContext, Connector, check, register_connector
from uniaudit_engine.result import NotApplicable, Observation, Status

PROTOCOL_COMMANDS = {
    "SSLv2": "ssl_2_0_cipher_suites",
    "SSLv3": "ssl_3_0_cipher_suites",
    "TLSv1.0": "tls_1_0_cipher_suites",
    "TLSv1.1": "tls_1_1_cipher_suites",
    "TLSv1.2": "tls_1_2_cipher_suites",
    "TLSv1.3": "tls_1_3_cipher_suites",
}


class TLSUnavailable(Exception):
    pass


@register_connector("tls")
class TLSConnector(Connector):
    scan: dict[str, Any] | None = None

    def connect(self) -> None:
        address = self.target.address if "://" in self.target.address else "https://" + self.target.address
        p = urlparse(address)
        self.host = p.hostname or ""
        self.port = p.port or int(self.target.params.get("tls_port", 443))
        self.ips = self.guard(self.host, self.port)

    def run_scan(self) -> dict[str, Any]:
        if self.scan is not None:
            return self.scan
        from sslyze import (
            ScanCommand,
            Scanner,
            ServerNetworkConfiguration,
            ServerNetworkLocation,
            ServerScanRequest,
            ServerScanStatusEnum,
        )

        location = ServerNetworkLocation(self.host, self.port, ip_address=self.ips[0])
        commands = {getattr(ScanCommand, c.upper()) for c in PROTOCOL_COMMANDS.values()} | {ScanCommand.CERTIFICATE_INFO}
        request = ServerScanRequest(server_location=location, scan_commands=commands,
                                    network_configuration=ServerNetworkConfiguration(
                                        tls_server_name_indication=self.host,
                                        network_timeout=int(self.options.timeout_s)))
        scanner = Scanner(per_server_concurrent_connections_limit=2, concurrent_server_scans_limit=1)
        scanner.queue_scans([request])
        result = next(iter(scanner.get_results()))
        if result.scan_status != ServerScanStatusEnum.COMPLETED:
            err = getattr(result.connectivity_error_trace, "exc_value", None) or result.connectivity_status
            raise TLSUnavailable(f"aucun service TLS joignable sur {self.host}:{self.port} ({err})")
        sr = result.scan_result
        protocols: dict[str, list[str]] = {}
        for name, attr in PROTOCOL_COMMANDS.items():
            attempt = getattr(sr, attr)
            if attempt.result is not None:
                protocols[name] = [s.cipher_suite.name for s in attempt.result.accepted_cipher_suites]
        cert = None
        assert sr is not None
        ci = sr.certificate_info.result
        if ci is not None and ci.certificate_deployments:
            d = ci.certificate_deployments[0]
            leaf = d.received_certificate_chain[0]
            cert = {
                "subject": leaf.subject.rfc4514_string(),
                "issuer": leaf.issuer.rfc4514_string(),
                "not_after": leaf.not_valid_after_utc.isoformat(),
                "days_left": (leaf.not_valid_after_utc - datetime.now(UTC)).days,
                "hostname_match": bool(getattr(d, "leaf_certificate_subject_matches_hostname", False)),
                "trusted": any(r.was_validation_successful for r in d.path_validation_results),
                "validation_errors": sorted({str(r.validation_error) for r in d.path_validation_results
                                             if not r.was_validation_successful and r.validation_error}),
                "received_chain_length": len(d.received_certificate_chain),
                "received_chain_valid_order": d.received_chain_has_valid_order,
                "self_signed": leaf.subject == leaf.issuer,
            }
        self.scan = {"host": self.host, "port": self.port, "ip": self.ips[0], "protocols": protocols, "cert": cert}
        return self.scan


def _scan(ctx: CheckContext) -> dict[str, Any]:
    tls: TLSConnector = ctx.connector("tls")
    try:
        return tls.run_scan()
    except TLSUnavailable as exc:
        ctx.cache["tls_unavailable"] = str(exc)
        raise


def _method(s: dict[str, Any]) -> str:
    return f"Scan TLS sslyze de {s['host']}:{s['port']} ({s['ip']})"


@check("tls", "protocols")
def protocols(ctx, v):
    """Protocoles acceptés : TLS 1.2/1.3 requis, protocoles obsolètes refusés."""
    try:
        s = _scan(ctx)
    except TLSUnavailable as exc:
        return Observation([], "Tentative de connexion TLS", {"error": str(exc)}, status=Status.NON_COMPLIANT,
                           message=str(exc))
    accepted = [p for p, suites in s["protocols"].items() if suites]
    forbidden = v["params"].get("forbidden", ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"])
    obsolete = [p for p in accepted if p in forbidden]
    modern = [p for p in accepted if p in ("TLSv1.2", "TLSv1.3")]
    ok = bool(modern) and not obsolete
    msg = ("protocoles obsolètes acceptés : " + ", ".join(obsolete)) if obsolete else \
        ("ni TLS 1.2 ni TLS 1.3 proposé" if not modern else "seuls TLS 1.2+ acceptés")
    return Observation(accepted, _method(s), {"protocols": {p: len(x) for p, x in s["protocols"].items()}},
                       status=Status.COMPLIANT if ok else Status.NON_COMPLIANT, message=msg)


@check("tls", "weak_ciphers")
def weak_ciphers(ctx, v):
    """Suites faibles acceptées (RC4, 3DES, NULL, EXPORT, anonymes, MD5…)."""
    try:
        s = _scan(ctx)
    except TLSUnavailable as exc:
        raise NotApplicable(str(exc)) from exc
    patterns = [re.compile(p, re.I) for p in v["params"].get("weak_patterns", [])]
    weak = sorted({c for suites in s["protocols"].values() for c in suites if any(p.search(c) for p in patterns)})
    return Observation(weak, _method(s), {"accepted": s["protocols"]})


@check("tls", "certificate_validity")
def certificate_validity(ctx, v):
    """Certificat de confiance, nom correspondant et expiration au-delà du seuil."""
    try:
        s = _scan(ctx)
    except TLSUnavailable as exc:
        return Observation(None, "Tentative de connexion TLS", {"error": str(exc)}, status=Status.NON_COMPLIANT,
                           message=str(exc))
    c = s["cert"]
    if c is None:
        return Observation(None, _method(s), {}, status=Status.ERROR, message="certificat non récupéré")
    min_days = int(v["params"].get("min_days", 15))
    issues = []
    if not c["trusted"]:
        issues.append("certificat non reconnu par les magasins de confiance" + (" (autosigné)" if c["self_signed"]
                                                                                else ""))
    if not c["hostname_match"]:
        issues.append("nom d'hôte non couvert par le certificat")
    if c["days_left"] <= min_days:
        issues.append(f"expire dans {c['days_left']} jours (minimum {min_days})")
    return Observation(c["days_left"], _method(s), {"certificate": c},
                       status=Status.NON_COMPLIANT if issues else Status.COMPLIANT,
                       message=" ; ".join(issues) or f"valide, expire dans {c['days_left']} jours")


@check("tls", "certificate_chain")
def certificate_chain(ctx, v):
    """Chaîne de certification complète et ordonnée jusqu'à une autorité de confiance."""
    try:
        s = _scan(ctx)
    except TLSUnavailable as exc:
        raise NotApplicable(str(exc)) from exc
    c = s["cert"]
    if c is None:
        return Observation(None, _method(s), {}, status=Status.ERROR, message="certificat non récupéré")
    ok = c["trusted"] and c["received_chain_valid_order"] is not False
    msg = "chaîne complète" if ok else ("; ".join(c["validation_errors"]) or "chaîne incomplète ou désordonnée")
    return Observation(c["received_chain_length"], _method(s), {"certificate": c},
                       status=Status.COMPLIANT if ok else Status.NON_COMPLIANT, message=msg)
