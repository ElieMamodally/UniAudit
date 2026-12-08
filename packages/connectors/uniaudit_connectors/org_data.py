"""Niveau 4 (CDC §8) : indicateurs fournis par l'organisation (export anonymisé ou vue
statistique). Seuls des indicateurs agrégés sont évalués, jamais de données nominatives."""
from __future__ import annotations

from typing import Any

from uniaudit_engine.connector import CheckContext, check
from uniaudit_engine.evaluator import evaluate
from uniaudit_engine.result import NotVerifiable, Observation, Status


@check("org_data", "indicators", targets=("web", "linux"), custom_expected=True)
def indicators(ctx: CheckContext, v: dict[str, Any]) -> Observation:
    """Chaque indicateur déclaré est comparé à son attendu (`expected: {indicateur: {opérateurs}}`)."""
    data = ctx.target.access.get("org_data")
    if not data:
        raise NotVerifiable("aucun indicateur fourni par l'organisation (niveau 4)")
    expected: dict[str, dict[str, Any]] = v["expected"]
    missing = [k for k in expected if k not in data]
    if missing:
        raise NotVerifiable("indicateurs non fournis : " + ", ".join(missing))
    failures, observed = [], {}
    for key, exp in expected.items():
        observed[key] = data[key]
        status, msg = evaluate(data[key], exp, ctx.params)
        if status != Status.COMPLIANT:
            failures.append(f"{key} : {msg}")
    return Observation(observed, "Indicateurs déclarés par l'organisation (niveau 4)",
                       {"indicators": observed, "source": data.get("_source", "déclaration")},
                       status=Status.NON_COMPLIANT if failures else Status.COMPLIANT,
                       message=" ; ".join(failures) or "indicateurs conformes")
