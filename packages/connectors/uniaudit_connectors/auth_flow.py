"""Parcours de connexion avec le compte de test fourni par l'organisation (CDC §6, §9.3).

Règles éthiques codées en dur :
  * au plus 10 échecs de connexion par exécution (plafond absolu), jamais de force brute ;
  * uniquement le compte de test fourni (ou un identifiant connu déclaré) ;
  * aucune donnée métier lue : seules les réponses HTTP du parcours sont analysées ;
  * chaque requête, y compris chaque redirection, passe par la protection SSRF.
Accès attendu : access["test_account"] = {username, password, login_url, protected_url,
logout_url?, logged_in_marker?, session_cookie?, username_field?, password_field?}
"""
from __future__ import annotations

import difflib
import re
import secrets
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from uniaudit_engine.connector import CheckContext, check
from uniaudit_engine.result import NotVerifiable, Observation, Status

from .guarded import guarded_client
from .html_utils import login_form
from .http import HTTPConnector

ABSOLUTE_CAP = 10
LOCKOUT_RE = re.compile(r"verrouill|bloqu|trop de tentatives|too many|locked|captcha|réessayez dans|"
                        r"try again (later|in)|rate.?limit", re.I)


def _account(ctx: CheckContext) -> dict[str, Any]:
    return ctx.target.access.get("test_account") or {}


def _base(ctx: CheckContext) -> str:
    http: HTTPConnector = ctx.connector("http")
    return http.base + "/"


def _login_url(ctx: CheckContext) -> str:
    url = _account(ctx).get("login_url") or ctx.params.get("login_url")
    if not url:
        raise NotVerifiable("URL de connexion non renseignée")
    return urljoin(_base(ctx), url)


def _client(ctx: CheckContext) -> httpx.Client:
    http: HTTPConnector = ctx.connector("http")

    def guard(request: httpx.Request) -> None:
        http.guard(request.url.host, request.url.port or (443 if request.url.scheme == "https" else 80))

    return guarded_client(guard=http.guard, verify=http.verify, timeout=ctx.options.timeout_s, follow_redirects=True,
                          user_agent=ctx.options.user_agent, event_hooks={"request": [guard]})


def _consume(ctx: CheckContext, failure: bool) -> None:
    key = "login_failures" if failure else "logins"
    cap = min(ctx.options.max_login_attempts, ABSOLUTE_CAP) if failure else ABSOLUTE_CAP
    n = ctx.cache.get(key, 0)
    if n >= cap:
        raise NotVerifiable(f"plafond de {cap} tentatives de connexion atteint pour cette exécution")
    ctx.cache[key] = n + 1
    ctx.pause()


def submit_login(ctx: CheckContext, client: httpx.Client, username: str, password: str,
                 expect_failure: bool) -> tuple[httpx.Response, dict[str, Any]]:
    _consume(ctx, expect_failure)
    acc = _account(ctx)
    page = client.get(_login_url(ctx))
    form = login_form(page.text, str(page.url))
    if form is None:
        raise NotVerifiable("formulaire de connexion introuvable")
    pwd_field = acc.get("password_field") or form.password_field()
    user_field = acc.get("username_field") or next(
        (n for n, a in form.fields.items() if a.get("type", "text").lower() in ("text", "email") and n != pwd_field),
        None)
    if not user_field:
        raise NotVerifiable("champ identifiant introuvable dans le formulaire")
    data = form.hidden_fields()
    data[str(user_field)] = username
    data[str(pwd_field)] = password
    t0 = time.perf_counter()
    r = client.request("GET" if form.method == "get" else "POST", form.action, data=data)
    trace = {"action": form.action, "status": r.status_code, "final_url": str(r.url),
             "duration_ms": round((time.perf_counter() - t0) * 1000), "hidden_fields": sorted(form.hidden_fields())}
    return r, trace


def _logged_in(ctx: CheckContext, client: httpx.Client) -> tuple[bool, dict[str, Any]]:
    acc = _account(ctx)
    if not acc.get("protected_url"):
        raise NotVerifiable("URL d'une page protégée non renseignée (protected_url)")
    url = urljoin(_base(ctx), acc["protected_url"])
    r = client.get(url)
    redirected = urlparse(str(r.url)).path.rstrip("/") != urlparse(url).path.rstrip("/")
    ok = r.status_code == 200 and not redirected
    if ok and acc.get("logged_in_marker"):
        # Texte littéral et non expression régulière : un motif fourni par l'utilisateur
        # pourrait bloquer le worker (retour arrière catastrophique)
        ok = str(acc["logged_in_marker"]).lower() in r.text.lower()
    return ok, {"url": str(r.url), "status": r.status_code}


def _valid_login(ctx: CheckContext, client: httpx.Client) -> dict[str, Any]:
    acc = _account(ctx)
    if not acc.get("username") or not acc.get("password"):
        raise NotVerifiable("compte de test non fourni")
    _, trace = submit_login(ctx, client, acc["username"], acc["password"], expect_failure=False)
    ok, state = _logged_in(ctx, client)
    if not ok:
        raise NotVerifiable("connexion du compte de test impossible (compte invalide ou verrouillé ?)")
    return {"login": trace, "protected_page": state}


def _known_user(ctx: CheckContext) -> str:
    user = _account(ctx).get("username") or ctx.params.get("known_username")
    if not user:
        raise NotVerifiable("aucun identifiant existant connu (compte de test ou known_username)")
    return user


def _normalize(text: str, remove: list[str]) -> str:
    for r in remove:
        text = text.replace(r, "")
    text = re.sub(r'value="[^"]{16,}"', 'value=""', text)  # jetons CSRF
    text = re.sub(r"\d+", "0", text)
    return re.sub(r"\s+", " ", text)


@check("auth_flow", "uniform_login_error")
def uniform_login_error(ctx, v):
    """Réponses identiques pour un compte existant et inexistant (anti-énumération)."""
    known = _known_user(ctx)
    unknown = f"uniaudit-{secrets.token_hex(5)}@invalid.example"
    pwd = "UniAudit-" + secrets.token_hex(8)
    with _client(ctx) as c1, _client(ctx) as c2:
        r1, t1 = submit_login(ctx, c1, known, pwd, expect_failure=True)
        r2, t2 = submit_login(ctx, c2, unknown, pwd, expect_failure=True)
    ratio = difflib.SequenceMatcher(None, _normalize(r1.text, [known]), _normalize(r2.text, [unknown])).ratio()
    same_status = r1.status_code == r2.status_code
    ok = same_status and ratio >= float(v["params"].get("min_similarity", 0.97))
    return Observation({"similarity": round(ratio, 3), "same_status": same_status},
                       "Deux échecs de connexion comparés (compte existant / inexistant)",
                       {"existing_account": t1, "unknown_account": t2},
                       status=Status.COMPLIANT if ok else Status.NON_COMPLIANT,
                       message=f"similarité des réponses : {ratio:.0%}")


@check("auth_flow", "login_rate_limit", order=100)
def login_rate_limit(ctx, v):
    """Limitation ou verrouillage après quelques échecs (5 à 10 essais au plus)."""
    known = _known_user(ctx)
    budget = min(int(v["params"].get("attempts", 8)), ctx.options.max_login_attempts, ABSOLUTE_CAP)
    budget -= ctx.cache.get("login_failures", 0)
    attempts, blocked_at = [], None
    with _client(ctx) as client:
        for i in range(1, max(budget, 0) + 1):
            try:
                r, t = submit_login(ctx, client, known, "UniAudit-" + secrets.token_hex(8), expect_failure=True)
            except NotVerifiable:
                break
            blocked = r.status_code in (423, 429) or "retry-after" in r.headers or bool(LOCKOUT_RE.search(r.text))
            t["blocked"] = blocked
            attempts.append(t)
            if blocked:
                blocked_at = i
                break
    total = ctx.cache.get("login_failures", 0)
    if blocked_at is None and len(attempts) >= 2 and attempts[-1]["duration_ms"] > attempts[0]["duration_ms"] + 2000:
        blocked_at = len(attempts)  # ralentissement progressif
    return Observation({"blocked_after": blocked_at, "failures_sent": total},
                       f"{len(attempts)} échecs volontaires (plafond absolu {ABSOLUTE_CAP})", {"attempts": attempts},
                       status=Status.COMPLIANT if blocked_at else Status.NON_COMPLIANT,
                       message=(f"limitation détectée après {blocked_at} échecs" if blocked_at
                                else f"aucune limitation après {total} échecs"))


def _cookies(client: httpx.Client) -> dict[str, str]:
    return {c.name: c.value or "" for c in client.cookies.jar}


@check("auth_flow", "session_regeneration")
def session_regeneration(ctx, v):
    """Nouvel identifiant de session après connexion et jeton CSRF sur le formulaire."""
    with _client(ctx) as client:
        page = client.get(_login_url(ctx))
        before = _cookies(client)
        form = login_form(page.text, str(page.url))
        csrf = bool(form and any(re.search(r"csrf|token|nonce|authenticity", n, re.I) for n in form.hidden_fields()))
        trace = _valid_login(ctx, client)
        after = _cookies(client)
    name = _account(ctx).get("session_cookie")
    fixed = [n for n in before if n in after and before[n] == after[n] and (name is None or n == name)]
    facts = {"session_id_regenerated": not fixed, "csrf_token": csrf}
    return Observation(facts, "Cookies avant/après connexion et analyse du formulaire",
                       {"cookies_before": sorted(before), "cookies_after": sorted(after), "not_regenerated": fixed,
                        **trace}, status=Status.COMPLIANT if all(facts.values()) else Status.NON_COMPLIANT)


@check("auth_flow", "logout_invalidation")
def logout_invalidation(ctx, v):
    """Après déconnexion, l'ancien cookie de session ne donne plus accès (invalidation serveur)."""
    acc = _account(ctx)
    if not acc.get("logout_url"):
        raise NotVerifiable("URL de déconnexion non renseignée (logout_url)")
    with _client(ctx) as client:
        trace = _valid_login(ctx, client)
        old = dict(_cookies(client))
        r = client.get(urljoin(_base(ctx), acc["logout_url"]))
        if r.status_code == 405:
            r = client.post(urljoin(_base(ctx), acc["logout_url"]))
    with _client(ctx) as replay:
        for n, val in old.items():
            replay.cookies.set(n, val)
        still, state = _logged_in(ctx, replay)
    return Observation({"session_valid_after_logout": still}, "Rejeu de l'ancien cookie après déconnexion",
                       {**trace, "logout_status": r.status_code, "replay": state},
                       status=Status.NON_COMPLIANT if still else Status.COMPLIANT)


@check("auth_flow", "session_timeout")
def session_timeout(ctx, v):
    """Durée de vie des cookies de session ; inactivité mesurée si `idle_wait_s` est fourni."""
    max_h = float(v["params"].get("max_hours", 12))
    with _client(ctx) as client:
        trace = _valid_login(ctx, client)
        cookies = [{"name": c.name, "expires": c.expires} for c in client.cookies.jar]
        too_long = [c.name for c in client.cookies.jar if c.expires and c.expires - time.time() > max_h * 3600]
        if too_long:
            return Observation({"long_lived_cookies": too_long}, "Durée de vie des cookies de session",
                               {"cookies": cookies, **trace}, status=Status.NON_COMPLIANT,
                               message=f"cookie(s) valide(s) plus de {max_h:g} h")
        wait = int(ctx.params.get("idle_wait_s", 0) or 0)
        if 0 < wait <= 1800:
            time.sleep(wait)
            still, state = _logged_in(ctx, client)
            return Observation({"session_valid_after_s": wait if still else None},
                               f"Inactivité de {wait} s puis accès à une page protégée",
                               {"cookies": cookies, "after_wait": state, **trace},
                               status=Status.NON_COMPLIANT if still else Status.COMPLIANT)
    raise NotVerifiable("expiration côté serveur non observable sans attente (renseigner idle_wait_s)")
