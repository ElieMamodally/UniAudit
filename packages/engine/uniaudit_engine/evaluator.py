"""Évaluation déclarative : compare une valeur relevée à `expected` (opérateurs YAML).

Opérateurs (combinables ; tous doivent être satisfaits) :
  equals, not_equals, in, not_in, regex, not_regex, empty, not_empty,
  min, max, contains_all, contains_none, subset_of, empty_list
Clés spéciales :
  if_empty            statut appliqué quand la valeur est vide
  case_sensitive      false par défaut
Une valeur "${nom}" est remplacée par le paramètre `nom` de la cible.
Aucun opérateur n'exécute de code : le YAML reste purement déclaratif.
"""
from __future__ import annotations

import re
from typing import Any

from .result import Status

SPECIAL_KEYS = {"if_empty", "case_sensitive"}
OPERATORS = {"equals", "not_equals", "in", "not_in", "regex", "not_regex", "empty", "not_empty",
             "min", "max", "contains_all", "contains_none", "subset_of", "empty_list"}


class ExpectationError(ValueError):
    pass


class MissingParameter(KeyError):
    pass


def resolve_params(value: Any, params: dict[str, Any]) -> Any:
    if isinstance(value, str):
        m = re.fullmatch(r"\$\{([a-zA-Z0-9_]+)\}", value.strip())
        if m:
            if params.get(m.group(1)) is None:
                raise MissingParameter(m.group(1))
            return params[m.group(1)]
        return value
    if isinstance(value, list):
        return [resolve_params(v, params) for v in value]
    if isinstance(value, dict):
        return {k: resolve_params(v, params) for k, v in value.items()}
    return value


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [line.strip() for line in str(value).splitlines() if line.strip()]


def _number(value: Any) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    m = re.search(r"-?\d+(?:\.\d+)?", str(value))
    if not m:
        raise ExpectationError(f"valeur numérique attendue, relevé : {value!r}")
    return float(m.group(0))


def is_empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) == 0
    return str(value).strip() == ""


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value).strip()


def validate_expected(expected: dict[str, Any]) -> None:
    unknown = set(expected) - OPERATORS - SPECIAL_KEYS
    if unknown:
        raise ExpectationError(f"opérateur(s) inconnu(s) : {', '.join(sorted(unknown))}")


def evaluate(value: Any, expected: dict[str, Any], params: dict[str, Any] | None = None) -> tuple[Status, str]:
    """Retourne (statut, explication en français)."""
    if not expected:
        raise ExpectationError("aucune valeur attendue définie")
    validate_expected(expected)
    try:
        expected = resolve_params(expected, params or {})
    except MissingParameter as exc:
        return Status.NOT_VERIFIABLE, f"paramètre de cible manquant : {exc.args[0]}"

    if is_empty(value) and "if_empty" in expected:
        return Status(expected["if_empty"]), "valeur vide"

    cs = bool(expected.get("case_sensitive", False))
    flags = 0 if cs else re.IGNORECASE

    def norm(x: Any) -> str:
        t = _text(x)
        return t if cs else t.lower()

    text = _text(value)
    failures: list[str] = []
    for op, target in expected.items():
        if op in SPECIAL_KEYS:
            continue
        if op == "equals" and norm(value) != norm(target):
            failures.append(f"attendu « {_text(target)} », relevé « {text} »")
        elif op == "not_equals" and norm(value) == norm(target):
            failures.append(f"valeur interdite « {_text(target)} »")
        elif op == "in" and norm(value) not in {norm(t) for t in target}:
            failures.append(f"« {text} » hors des valeurs admises ({', '.join(map(_text, target))})")
        elif op == "not_in" and norm(value) in {norm(t) for t in target}:
            failures.append(f"« {text} » fait partie des valeurs interdites")
        elif op == "regex" and not re.search(str(target), text, flags | re.MULTILINE):
            failures.append(f"motif attendu absent : {target}")
        elif op == "not_regex":
            m = re.search(str(target), text, flags | re.MULTILINE)
            if m:
                failures.append(f"motif interdit présent : « {m.group(0)[:80]} »")
        elif op == "empty" and bool(target) != is_empty(value):
            failures.append("valeur non vide" if target else "valeur vide")
        elif op == "not_empty" and bool(target) == is_empty(value):
            failures.append("valeur vide" if target else "valeur non vide")
        elif op == "min" and _number(value) < float(target):
            failures.append(f"{_number(value):g} < minimum {target}")
        elif op == "max" and _number(value) > float(target):
            failures.append(f"{_number(value):g} > maximum {target}")
        elif op == "contains_all":
            have = {norm(e) for e in as_list(value)}
            missing = [str(t) for t in target if norm(t) not in have]
            if missing:
                failures.append("manquants : " + ", ".join(missing))
        elif op == "contains_none":
            have = {norm(e) for e in as_list(value)}
            present = [str(t) for t in target if norm(t) in have]
            if present:
                failures.append("présents : " + ", ".join(present))
        elif op == "subset_of":
            allowed = {norm(t) for t in as_list(target)}
            extra = [e for e in as_list(value) if norm(e) not in allowed]
            if extra:
                failures.append("non autorisés : " + ", ".join(extra))
        elif op == "empty_list" and bool(target) != (len(as_list(value)) == 0):
            failures.append("éléments relevés : " + ", ".join(as_list(value)[:10]))

    if failures:
        return Status.NON_COMPLIANT, " ; ".join(failures)
    return Status.COMPLIANT, "conforme à l'attendu"
