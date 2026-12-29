"""Alertes e-mail (CDC F-12) : écart critique, audit terminé/échoué, certificat proche
d'expiration. Désactivables ; aucun secret n'est jamais inclus. Sans SMTP configuré,
le message est écrit dans les journaux (mode console, développement)."""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Asset, AuditRun, Correlation, Finding, Organization, Result

log = logging.getLogger("uniaudit.notifications")


def send_email(to: list[str], subject: str, body: str) -> bool:
    """Envoie un message ; renvoie False (sans lever) si l'envoi n'a pas eu lieu."""
    s = get_settings()
    if not to:
        return False
    if not s.smtp_host:
        if s.is_prod:  # le corps contient des liens à usage unique : jamais dans les journaux de production
            log.warning("e-mail non envoyé (SMTP non configuré) : %s", subject)
        else:
            log.info("[e-mail console] à %s — %s\n%s", ", ".join(to), subject, body)
        return False
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, ", ".join(to), subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as smtp:
            if s.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())  # certificat du serveur vérifié
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException):
        log.exception("envoi SMTP impossible : %s", subject)
        return False
    return True


def after_run(db: Session, org: Organization, run: AuditRun, new: list[Finding], correlations: list[Correlation]):
    to = list(org.alert_emails or [])
    if not to:
        return
    url = f"{get_settings().public_url}/audits"
    lines = [f"Audit {run.trigger} terminé avec le statut : {run.status}."]
    critical = [f for f in new if f.priority == "critical"]
    if critical:
        lines.append(f"{len(critical)} nouvel(s) écart(s) critique(s) :")
        for f in critical:
            a = db.get(Asset, f.asset_id)
            lines.append(f"  - {f.control_code} sur {a.name if a else '?'}")
    for c in correlations:
        if c.severity in ("critical", "high"):
            lines.append(f"Risque corrélé ({c.severity}) : {c.title}")
    certs = db.scalars(select(Result).where(Result.run_id == run.id, Result.control_code == "WEB-05",
                                            Result.status == "non_compliant"))
    for r in certs:
        lines.append(f"Certificat à vérifier : {r.message}")
    if run.status in ("failed", "partial") or critical or len(lines) > 1:
        lines.append(f"\nDétails : {url}")
        send_email(to, f"[UniAudit] {org.name} – audit {run.status}", "\n".join(lines))
