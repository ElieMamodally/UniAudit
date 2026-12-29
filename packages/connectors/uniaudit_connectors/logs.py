"""Indicateurs de journaux (CDC §8 niveau 3) : seules des statistiques agrégées et
pseudonymisées sortent de la cible, jamais le contenu des journaux."""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any

from uniaudit_engine.connector import CheckContext, check
from uniaudit_engine.result import NotVerifiable, Observation, Status

from .ssh_linux import PERMISSION_DENIED, SSHConnector

CMD_FAILURES = (
    "( journalctl -u ssh -u sshd --since '-7 days' --no-pager -q 2>/dev/null"
    " || cat /var/log/auth.log /var/log/secure 2>/dev/null )"
    " | grep -E 'Failed password|Invalid user|authentication failure' | tail -n 20000"
)
CMD_DETECTION = "systemctl is-active fail2ban crowdsec sshguard wazuh-agent 2>/dev/null"
# Noms de processus seulement : « pgrep -f » trouverait sa propre ligne de commande dans le shell SSH
CMD_PROCESSES = "ps -eo comm="
DETECTION_PROCESSES = ("fail2ban", "crowdsec", "sshguard", "wazuh")
IP_RE = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,39})\b", re.I)
HOUR_RE = re.compile(r"^(\w{3}\s+\d+\s+\d{2})|^(\d{4}-\d{2}-\d{2}T\d{2})")


def pseudonymize_ip(ip: str, salt: str = "uniaudit") -> str:
    return "ip-" + hashlib.sha256(f"{salt}:{ip}".encode()).hexdigest()[:10]


def failure_indicators(lines: list[str], salt: str = "uniaudit") -> dict[str, Any]:
    per_ip: Counter[str] = Counter()
    per_hour: Counter[str] = Counter()
    for line in lines:
        m = IP_RE.search(line)
        if m:
            per_ip[pseudonymize_ip(m.group(1), salt)] += 1
        h = HOUR_RE.search(line)
        if h:
            per_hour[h.group(0)] += 1
    mean = (sum(per_hour.values()) / len(per_hour)) if per_hour else 0
    peak = max(per_hour.values()) if per_hour else 0
    return {
        "failures_total": len(lines),
        "distinct_ips": len(per_ip),
        "max_failures_per_ip": max(per_ip.values()) if per_ip else 0,
        "top_ips_pseudonymized": per_ip.most_common(5),
        "hourly_peak": peak,
        "hourly_mean": round(mean, 1),
        "peak_detected": bool(per_hour) and peak > max(20, 5 * mean),
    }


@check("logs", "auth_failure_indicators", targets=("linux",))
def auth_failure_indicators(ctx: CheckContext, v: dict[str, Any]) -> Observation:
    """Échecs d'authentification agrégés (IP pseudonymisées) et mécanisme de détection actif."""
    ssh: SSHConnector = ctx.connector("ssh")
    _, out, err = ssh.run(CMD_FAILURES)
    if not out.strip() and PERMISSION_DENIED.search(err):
        raise NotVerifiable("journaux d'authentification illisibles (ajouter le compte d'audit au groupe adm)")
    lines = [line for line in out.splitlines() if line.strip()]
    ind = failure_indicators(lines, salt=str(ctx.params.get("pseudonymization_salt", "uniaudit")))
    _, active, _ = ssh.run(CMD_DETECTION)
    _, procs, _ = ssh.run(CMD_PROCESSES)
    ind["detection_active"] = "active" in active.split() or any(
        p.strip().startswith(DETECTION_PROCESSES) for p in procs.splitlines())
    threshold = int(v["params"].get("max_failures_per_ip", 50))
    if ind["detection_active"]:
        status, msg = Status.COMPLIANT, "mécanisme de détection/blocage actif"
    elif ind["max_failures_per_ip"] > threshold or ind["peak_detected"]:
        status, msg = Status.NON_COMPLIANT, "anomalies présentes sans mécanisme de détection"
    else:
        status, msg = Status.NON_COMPLIANT, "aucun mécanisme de détection d'anomalies actif"
    value = {k: ind[k] for k in ("failures_total", "distinct_ips", "max_failures_per_ip", "peak_detected",
                                  "detection_active")}
    return Observation(value, "Indicateurs agrégés des journaux d'authentification (IP pseudonymisées)",
                       {"indicators": ind, "command": CMD_FAILURES}, status=status, message=msg)
