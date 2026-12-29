"""Rapports PDF par public (CDC F-11) : direction, technique, audit, externe.

Chaque rapport indique périmètre, date, couverture, contrôles non vérifiables et limites.
Le PDF est généré par WeasyPrint depuis un modèle HTML ; son SHA-256 est stocké.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_engine.connector import ACCESS_LABELS_FR
from uniaudit_engine.library import SEVERITY_FR
from uniaudit_engine.result import STATUS_LABELS_FR, Status
from uniaudit_engine.scoring import band

from ..config import get_settings
from ..deps import now
from ..models import (
    Asset,
    Correlation,
    Evidence,
    Finding,
    Organization,
    Report,
    Result,
    ScoreSnapshot,
    Service,
    ServiceAsset,
    Ticket,
)
from .findings import STATE_LABELS_FR
from .library_service import get_library, thresholds_for
from .scoring_service import compute, latest_results

TEMPLATES = Path(__file__).resolve().parent / "report_templates"
TYPES = {"executive": "Synthèse direction", "technical": "Plan de correction technique",
         "audit": "Rapport d'audit", "external": "Dossier auditeur externe"}
LIMITS = [
    "Seuls les contrôles techniques automatisables sont couverts ; gouvernance, processus et entretiens restent à la charge de l'auditeur.",  # noqa: E501
    "Un scan externe ne voit que la surface exposée et ne remplace pas un test d'intrusion.",
    "Les contrôles non vérifiables sont exclus du score : le taux de couverture doit être lu avec le score.",
    "UniAudit vérifie la présence de mécanismes de prévention et de détection ; il ne prouve pas l'absence de fraude.",
    "Les rattachements aux référentiels ne valent pas certification ; l'interprétation finale revient à un auditeur humain.",
]

_env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
_env.filters["pct"] = lambda v: "indisponible" if v is None else f"{v:.0f} %"
_env.filters["dt"] = lambda d: d.strftime("%d/%m/%Y %H:%M") if d else "—"
_env.filters["d"] = lambda d: d.strftime("%d/%m/%Y") if d else "—"


def gather(db: Session, org: Organization, start: datetime, end: datetime) -> dict[str, Any]:
    lib = get_library()
    thresholds, cap = thresholds_for(org)
    computed = compute(db, org, persist=False)
    assets = list(db.scalars(select(Asset).where(Asset.organization_id == org.id, Asset.archived_at.is_(None))
                             .order_by(Asset.name)))
    services = list(db.scalars(select(Service).where(Service.organization_id == org.id, Service.archived_at.is_(None))
                               .order_by(Service.name)))
    asset_rows = []
    not_verifiable = []
    for a in assets:
        res = latest_results(db, a.id)
        sc = computed.assets.get(a.id)
        for r in res.values():
            if r.status in ("not_verifiable", "error"):
                not_verifiable.append({"asset": a.name, "control": r.control_code, "status": STATUS_LABELS_FR[Status(r.status)],
                                       "reason": r.message or ""})
        asset_rows.append({"asset": a, "score": sc, "band": band(sc.value if sc else None, thresholds),
                           "results": sorted(res.values(), key=lambda r: r.control_code)})
    service_rows = []
    for s in services:
        sc = computed.services.get(s.id)
        ids = list(db.scalars(select(ServiceAsset.asset_id).where(ServiceAsset.service_id == s.id)))
        service_rows.append({"service": s, "score": sc, "band": band(sc.value if sc else None, thresholds),
                             "assets": [a.name for a in assets if a.id in ids]})
    names = {a.id: a for a in assets}
    open_findings = list(db.scalars(select(Finding).where(Finding.organization_id == org.id,
                                                          Finding.state != "closed")))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    open_findings.sort(key=lambda f: (order[f.priority], -f.severity, f.control_code))
    tickets = {t.finding_id: t for t in db.scalars(select(Ticket).where(Ticket.organization_id == org.id))}
    finding_rows = []
    for f in open_findings:
        ev_hash = None
        if f.last_result_id:
            ev = db.scalar(select(Evidence).where(Evidence.result_id == f.last_result_id))
            ev_hash = ev.sha256 if ev else None
        c = lib.controls.get(f.control_code)
        finding_rows.append({"f": f, "asset": names.get(f.asset_id), "control": c, "ticket": tickets.get(f.id),
                             "evidence": ev_hash, "state": STATE_LABELS_FR[f.state],
                             "priority": SEVERITY_FR[f.priority],
                             "access": ACCESS_LABELS_FR.get(c.access_level, "") if c else ""})
    correlations = list(db.scalars(select(Correlation).where(Correlation.organization_id == org.id,
                                                             Correlation.state != "resolved")))
    trend = list(db.scalars(select(ScoreSnapshot).where(ScoreSnapshot.organization_id == org.id,
                                                        ScoreSnapshot.scope == "organization",
                                                        ScoreSnapshot.computed_at >= start,
                                                        ScoreSnapshot.computed_at <= end)
                            .order_by(ScoreSnapshot.computed_at)))
    evidences = list(db.execute(
        select(Result, Evidence, Asset).join(Evidence, Evidence.result_id == Result.id)
        .join(Asset, Asset.id == Result.asset_id)
        .where(Result.organization_id == org.id, Result.checked_at >= start, Result.checked_at <= end)
        .order_by(Result.checked_at.desc()).limit(500)))
    profile = lib.profiles.get(org.profile_code)
    return {
        "org": org, "profile": profile, "start": start, "end": end, "generated_at": now(),
        "score": computed.organization, "band": band(computed.organization.value, thresholds),
        "thresholds": thresholds, "cap": cap,
        "assets": asset_rows, "services": service_rows, "findings": finding_rows,
        "top_risks": finding_rows[:3], "correlations": correlations, "trend": trend,
        "not_verifiable": not_verifiable, "evidences": evidences, "limits": LIMITS,
        "frameworks": [lib.frameworks[f].title for f in (profile.frameworks if profile else []) if f in lib.frameworks],
        "status_fr": {s.value: lab for s, lab in STATUS_LABELS_FR.items()}, "lib": lib,
        "severity_fr": SEVERITY_FR,
    }


def render_html(kind: str, data: dict[str, Any]) -> str:
    return _env.get_template(f"{kind}.html").render(kind_label=TYPES[kind], **data)


def _no_fetch(url: str, *_, **__):
    raise ValueError("ressource externe interdite dans un rapport")


def html_to_pdf(html: str) -> bytes:
    from weasyprint import HTML  # import tardif : dépendances système (Pango)

    # Modèles autonomes : ni fichier local ni URL ne doivent pouvoir être chargés (SSRF, lecture de fichiers)
    return HTML(string=html, url_fetcher=_no_fetch).write_pdf()


def generate(db: Session, org: Organization, kind: str, start: datetime, end: datetime, user_id=None) -> Report:
    if kind not in TYPES:
        raise ValueError("type de rapport inconnu")
    data = gather(db, org, start, end)
    pdf = html_to_pdf(render_html(kind, data))
    digest = hashlib.sha256(pdf).hexdigest()
    rid = uuid.uuid4()
    in_db = get_settings().reports_in_db
    path = Path("")
    if not in_db:
        folder = get_settings().storage_dir / "reports" / str(org.id)
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{rid}.pdf"
        path.write_bytes(pdf)
    sc = data["score"]
    rep = Report(id=rid, organization_id=org.id, type=kind,
                 title=f"{TYPES[kind]} – {org.name} – {end:%d/%m/%Y}", period_start=start, period_end=end,
                 file_path="" if in_db else str(path), content=pdf if in_db else None, sha256=digest, created_by=user_id,
                 coverage={"verified": sc.verified, "applicable": sc.applicable, "coverage": sc.coverage,
                           "score": sc.value})
    db.add(rep)
    return rep


def load_pdf(rep: Report) -> bytes | None:
    """Contenu du rapport, ou None s'il est absent ou altéré (empreinte SHA-256 différente)."""
    data = rep.content
    if data is None and rep.file_path and Path(rep.file_path).is_file():
        data = Path(rep.file_path).read_bytes()
    return data if data is not None and hashlib.sha256(data).hexdigest() == rep.sha256 else None
