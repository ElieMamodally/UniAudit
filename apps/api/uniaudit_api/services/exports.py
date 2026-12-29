"""Exports (CDC F-11) : CSV des résultats et archive de preuves avec manifeste SHA-256."""
from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_engine.result import canonical_json, sha256_hex

from ..deps import now
from ..models import Asset, Evidence, Organization, Result


def csv_safe(value):
    """Neutralise les formules (=, +, -, @…) : les valeurs relevées viennent de cibles non fiables."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def results_csv(db: Session, org: Organization, start: datetime, end: datetime) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["date_utc", "actif", "adresse", "controle", "version", "statut", "valeur_relevee", "methode",
                "message", "acces", "poids", "preuve_sha256"])
    rows = db.execute(select(Result, Asset, Evidence).join(Asset, Asset.id == Result.asset_id)
                      .outerjoin(Evidence, Evidence.result_id == Result.id)
                      .where(Result.organization_id == org.id, Result.checked_at >= start, Result.checked_at <= end)
                      .order_by(Result.checked_at))
    for r, a, e in rows:
        w.writerow([csv_safe(x) for x in (r.checked_at.isoformat(), a.name, a.address, r.control_code, r.control_version,
                    r.status, json.dumps(r.observed_value, ensure_ascii=False), r.method, r.message or "",
                    r.access_level, r.weight, e.sha256 if e else "")])
    return buf.getvalue()


def evidence_archive(db: Session, org: Organization, start: datetime, end: datetime,
                     asset_id=None) -> tuple[bytes, str]:
    """Archive ZIP : un fichier JSON canonique par preuve + manifest.json (SHA-256 de chaque fichier
    et vérification de l'empreinte enregistrée). Renvoie (zip, sha256 du manifeste)."""
    q = (select(Result, Evidence, Asset).join(Evidence, Evidence.result_id == Result.id)
         .join(Asset, Asset.id == Result.asset_id)
         .where(Result.organization_id == org.id, Result.checked_at >= start, Result.checked_at <= end))
    if asset_id:
        q = q.where(Result.asset_id == asset_id)
    entries = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r, e, a in db.execute(q.order_by(Result.checked_at)):
            body = canonical_json(e.content)
            label = re.sub(r"[^\w-]+", "_", a.name)[:60]  # pas de « ../ » dans l'archive
            name = f"evidence/{r.checked_at:%Y%m%dT%H%M%S}_{label}_{r.control_code}_{e.id}.json"
            z.writestr(name, body)
            recomputed = sha256_hex(e.content)
            entries.append({"file": name, "sha256": sha256_hex(body), "recorded_sha256": e.sha256,
                            "integrity_ok": recomputed == e.sha256, "asset": a.name, "address": a.address,
                            "control": r.control_code, "status": r.status, "checked_at": r.checked_at.isoformat()})
        manifest = {"organization": org.name, "generated_at": now().isoformat(), "period": [start.isoformat(),
                    end.isoformat()], "algorithm": "SHA-256 sur JSON canonique (clés triées, UTF-8, sans espaces)",
                    "count": len(entries), "entries": entries}
        manifest_body = json.dumps(manifest, ensure_ascii=False, indent=2)
        z.writestr("manifest.json", manifest_body)
        z.writestr("LISEZMOI.txt",
                   "Vérification : sha256sum evidence/<fichier> doit correspondre au champ sha256 du manifeste.\n"
                   "recorded_sha256 est l'empreinte enregistrée en base au moment de la collecte.\n")
    return buf.getvalue(), sha256_hex(manifest_body)
