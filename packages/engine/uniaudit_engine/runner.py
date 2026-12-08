"""Exécution des contrôles sur une cible et normalisation des résultats (CDC §4.2).

Un échec de connecteur n'interrompt jamais les autres contrôles (CDC §14 Résilience).
"""
from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from typing import Any

from .connector import CHECKS, CheckContext, ExecutionOptions, Target, load_plugins
from .evaluator import ExpectationError, evaluate
from .library import Control, Library
from .network_guard import BlockedTarget
from .result import CheckResult, NotApplicable, NotVerifiable, Observation, Status

ProgressCallback = Callable[[int, int, CheckResult], None]
CancelCallback = Callable[[], bool]


class AuditCancelled(Exception):
    pass


def _params(control: Control, target: Target) -> dict[str, Any]:
    params = dict(control.verification.params)
    params.update(target.params)  # les paramètres de la cible priment sur ceux de la fiche
    return params


def run_control(ctx: CheckContext, control: Control, weight: int) -> CheckResult:
    spec = CHECKS[(control.verification.connector, control.verification.check)]
    base: dict[str, Any] = dict(control_id=control.id, control_version=control.version, title=control.title,
                severity=control.severity, weight=weight, access_level=control.access_level)
    t0 = time.perf_counter()

    def done(status: Status, obs: Observation | None = None, message: str | None = None) -> CheckResult:
        return CheckResult(
            status=status,
            observed_value=obs.value if obs else None,
            method=obs.method if obs else f"{spec.connector}.{spec.name}",
            message=message or (obs.message if obs else None),
            evidence=obs.evidence if obs else {},
            duration_ms=round((time.perf_counter() - t0) * 1000),
            **base,
        )

    if control.access_level not in ctx.target.available_levels():
        return done(Status.NOT_VERIFIABLE, message=f"accès « {control.access_level} » non fourni par l'organisation")
    failed = ctx.cache.get(f"failed:{spec.connector}")
    if failed:
        return done(Status.ERROR, message=failed)

    ctx.params = _params(control, ctx.target)
    verification = control.verification.model_dump()
    try:
        obs = spec.fn(ctx, verification)
    except NotVerifiable as exc:
        return done(Status.NOT_VERIFIABLE, message=str(exc))
    except NotApplicable as exc:
        return done(Status.NOT_APPLICABLE, message=str(exc))
    except BlockedTarget as exc:
        ctx.cache[f"failed:{spec.connector}"] = f"cible refusée : {exc}"
        return done(Status.ERROR, message=f"cible refusée : {exc}")
    except Exception as exc:  # noqa: BLE001 - toute erreur de collecte est normalisée
        msg = f"{exc.__class__.__name__} : {exc}"[:500]
        if spec.connector not in ctx.connectors:  # la connexion elle-même a échoué
            ctx.cache[f"failed:{spec.connector}"] = f"connexion {spec.connector} impossible : {msg}"
        return done(Status.ERROR, message=msg)

    if obs.status is not None:
        return done(obs.status, obs)
    expected = control.verification.expected
    if not isinstance(expected, dict):
        return done(Status.ERROR, obs, "fiche incomplète : aucune valeur attendue exploitable")
    try:
        status, message = evaluate(obs.value, expected, ctx.params)
    except ExpectationError as exc:
        return done(Status.ERROR, obs, str(exc))
    return done(status, obs, obs.message or message)


def run_target(
    target: Target,
    controls: Iterable[Control],
    library: Library | None = None,
    profile: str | None = None,
    weights: dict[str, int] | None = None,
    options: ExecutionOptions | None = None,
    on_progress: ProgressCallback | None = None,
    should_cancel: CancelCallback | None = None,
) -> list[CheckResult]:
    load_plugins()
    options = options or ExecutionOptions()
    selected = [c for c in controls if c.target == target.type]
    selected.sort(key=lambda c: (CHECKS[(c.verification.connector, c.verification.check)].order, c.id))
    ctx = CheckContext(target=target, options=options, params={})
    results: list[CheckResult] = []
    try:
        for i, control in enumerate(selected, start=1):
            if should_cancel and should_cancel():
                raise AuditCancelled()
            if weights and control.id in weights:
                weight = weights[control.id]
            elif library is not None:
                weight = library.weight(control.id, profile)
            else:
                weight = control.weight
            result = run_control(ctx, control, weight)
            results.append(result)
            if on_progress:
                on_progress(i, len(selected), result)
    finally:
        ctx.close()
    return results
