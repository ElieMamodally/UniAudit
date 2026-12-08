"""Matrice des rôles et permissions (CDC §3). Vérifiée côté serveur sur chaque route."""
from __future__ import annotations

ROLES = ["org_admin", "auditor", "tech_lead", "reader", "external_auditor"]
ROLE_LABELS_FR = {
    "platform_admin": "Administrateur plateforme",
    "org_admin": "Administrateur d'organisation",
    "auditor": "Auditeur",
    "tech_lead": "Responsable technique",
    "reader": "Lecteur (direction)",
    "external_auditor": "Auditeur externe",
}
PRIVILEGED_ROLES = {"org_admin", "auditor"}  # MFA obligatoire (avec l'administrateur plateforme)

A, AU, T, R, X = "org_admin", "auditor", "tech_lead", "reader", "external_auditor"

PERMISSIONS: dict[str, set[str]] = {
    "org.read": {A, AU, T, R, X},
    "org.manage": {A},  # membres, seuils, planifications, alertes, rétention
    "members.read": {A, AU},
    "assets.read": {A, AU, T, R},
    "assets.write": {A},
    "ownership.manage": {A, AU},
    "credentials.manage": {A},
    "controls.read": {A, AU, T},
    "controls.override": {A, AU},
    "audits.read": {A, AU, T},
    "audits.run": {A, AU},
    "schedules.manage": {A},
    "results.read": {A, AU, T, X},
    "evidence.read": {A, AU, T, X},
    "evidence.export": {A, AU, X},
    "evidence.legal_hold": {A, AU},
    "findings.read": {A, AU, T},
    "findings.qualify": {A, AU},  # valider/modifier un constat, contester une corrélation
    "findings.assign": {A, AU},
    "findings.comment": {A, AU, T},
    "findings.retest": {A, AU, T},
    "reports.generate": {A, AU},
    "reports.read": {A, AU, T, R, X},
    "dashboard.read": {A, AU, T, R},
    "audit_logs.read": {A, AU},
    "export.csv": {A, AU, T},
}

# Types de rapports visibles par rôle
REPORT_TYPES_BY_ROLE = {
    A: {"executive", "technical", "audit", "external"},
    AU: {"executive", "technical", "audit", "external"},
    T: {"technical"},
    R: {"executive"},
    X: {"external", "audit"},
}


def allowed(role: str | None, permission: str, platform_admin: bool = False) -> bool:
    if permission not in PERMISSIONS:
        raise KeyError(f"permission inconnue : {permission}")
    return role in PERMISSIONS[permission]
