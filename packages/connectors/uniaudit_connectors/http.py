"""Connecteur HTTP : contrôles externes passifs (en-têtes, cookies, redirections, chemins
sensibles, méthodes, CMS, RGPD). Aucune exploitation, débit et volume limités, chaque
requête (y compris chaque redirection) repasse par la protection SSRF."""
from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from uniaudit_engine.connector import CheckContext, Connector, check, register_connector
from uniaudit_engine.result import NotApplicable, NotVerifiable, Observation, Status

from .guarded import guarded_client
from .html_utils import login_form, meta_generator


def base_url(address: str) -> str:
    if not re.match(r"^https?://", address, re.I):
        address = "https://" + address
    p = urlparse(address)
    return f"{p.scheme}://{p.netloc}"


@register_connector("http")
class HTTPConnector(Connector):
    def connect(self) -> None:
        self.base = base_url(self.target.address)
        # Le laboratoire peut utiliser un certificat autosigné : la collecte HTTP continue,
        # mais WEB-05/WEB-06 restent évalués en mode strict par le connecteur TLS.
        self.verify = not self.target.params.get("allow_invalid_certificate", False)
        self.client = guarded_client(guard=self.guard, verify=self.verify, timeout=self.options.timeout_s,
                                     user_agent=self.options.user_agent)
        self.count = 0

    def _guard_url(self, url: str) -> None:
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise NotVerifiable(f"schéma refusé : {p.scheme}")
        self.guard(p.hostname or "", p.port or (443 if p.scheme == "https" else 80))

    def request(self, method: str, url: str, ctx: CheckContext | None = None, **kw) -> httpx.Response:
        if self.count >= self.options.max_requests:
            raise NotVerifiable("plafond de requêtes HTTP atteint pour cette exécution")
        self._guard_url(url)
        if ctx is not None and self.count:
            ctx.pause()
        self.count += 1
        try:
            return self.client.request(method, url, **kw)
        except httpx.ConnectError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise NotVerifiable("certificat invalide : collecte HTTP impossible en mode strict") from exc
            raise

    def get_following(self, url: str, ctx: CheckContext | None = None, max_hops: int = 5):
        """GET avec suivi manuel des redirections (chaque saut est contrôlé)."""
        chain: list[dict[str, Any]] = []
        r = None
        for _ in range(max_hops + 1):
            r = self.request("GET", url, ctx)
            chain.append({"url": url, "status": r.status_code, "location": r.headers.get("location")})
            if r.is_redirect and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            break
        return r, chain

    def close(self) -> None:
        self.client.close()


def homepage(ctx: CheckContext) -> tuple[httpx.Response, list[dict[str, Any]]]:
    if "home" not in ctx.cache:
        http: HTTPConnector = ctx.connector("http")
        ctx.cache["home"] = http.get_following(http.base + "/", ctx)
    return ctx.cache["home"]


def soft_404(ctx: CheckContext) -> httpx.Response:
    if "soft404" not in ctx.cache:
        http: HTTPConnector = ctx.connector("http")
        ctx.cache["soft404"] = http.request("GET", f"{http.base}/uniaudit-{secrets.token_hex(6)}", ctx)
    return ctx.cache["soft404"]


def _headers(r: httpx.Response) -> dict[str, str]:
    return {k: v for k, v in r.headers.items() if k.lower() != "set-cookie"}


@check("http", "https_redirect")
def https_redirect(ctx, v):
    """Schéma final après une requête en HTTP clair."""
    http: HTTPConnector = ctx.connector("http")
    host = urlparse(http.base).netloc
    try:
        r, chain = http.get_following(f"http://{host}/", ctx)
    except httpx.ConnectError:
        return Observation("port 80 fermé", f"GET http://{host}/", {"http": "connexion refusée"},
                           status=Status.COMPLIANT, message="aucun service HTTP en clair")
    return Observation(urlparse(str(r.url)).scheme, f"GET http://{host}/ avec suivi des redirections",
                       {"chain": chain})


@check("http", "required_headers", custom_expected=True)
def required_headers(ctx, v):
    """En-têtes de sécurité attendus (liste `expected`)."""
    r, _ = homepage(ctx)
    present = {k.lower() for k in r.headers.keys()}
    missing = [h for h in v["expected"] if h.lower() not in present]
    return Observation([h for h in v["expected"] if h.lower() in present], f"GET {r.url} : en-têtes de réponse",
                       {"url": str(r.url), "status": r.status_code, "headers": _headers(r)},
                       status=Status.NON_COMPLIANT if missing else Status.COMPLIANT,
                       message=("manquants : " + ", ".join(missing)) if missing else "tous présents")


@check("http", "version_disclosure")
def version_disclosure(ctx, v):
    """En-têtes divulguant un numéro de version."""
    r, _ = homepage(ctx)
    names = v["params"].get("headers", ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"])
    seen = {n: r.headers.get(n) for n in names if r.headers.get(n)}
    leaks = [f"{n}: {val}" for n, val in seen.items() if re.search(r"\d+(\.\d+)+", val)]
    return Observation(leaks, "Analyse des en-têtes Server / X-Powered-By", {"url": str(r.url), "headers": seen})


def _cookie_attrs(raw: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
    return {"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite"), "expires": attrs.get("expires"), "max_age": attrs.get("max-age")}


def cookies_set(ctx, pages: list[str]) -> list[dict[str, Any]]:
    http: HTTPConnector = ctx.connector("http")
    out = []
    for p in pages:
        r = http.request("GET", urljoin(http.base + "/", p), ctx)
        for raw in r.headers.get_list("set-cookie"):
            c = _cookie_attrs(raw)
            c["page"] = p
            out.append(c)
    return out


@check("http", "cookie_flags")
def cookie_flags(ctx, v):
    """Cookies sans Secure, HttpOnly ou SameSite."""
    pages = ["/"] + ([ctx.params["login_url"]] if ctx.params.get("login_url") else [])
    cookies = cookies_set(ctx, pages)
    if not cookies:
        raise NotApplicable("aucun cookie déposé sur les pages analysées")
    defects = []
    for c in cookies:
        miss = [f for f in ("secure", "httponly") if not c[f]] + ([] if c["samesite"] else ["samesite"])
        if miss:
            defects.append(f"{c['name']} ({', '.join(miss)})")
    return Observation(defects, "Analyse des en-têtes Set-Cookie", {"cookies": cookies})


@check("http", "cookies_before_consent")
def cookies_before_consent(ctx, v):
    """Cookies non essentiels déposés par le serveur dès la première visite."""
    cookies = cookies_set(ctx, ["/"])
    patterns = [re.compile(m, re.I) for m in v["params"].get("non_essential_patterns", [])]
    bad = sorted({c["name"] for c in cookies if any(p.search(c["name"]) for p in patterns)})
    return Observation(bad, "Première visite sans consentement, cookies posés par le serveur (sans JavaScript ; "
                            "les traceurs ajoutés côté navigateur nécessitent le check navigateur)",
                       {"cookies": [c["name"] for c in cookies]})


@check("http", "sensitive_paths")
def sensitive_paths(ctx, v):
    """Chemins sensibles accessibles (comparaison à une page 404 de référence)."""
    http: HTTPConnector = ctx.connector("http")
    ref = soft_404(ctx)
    exposed, details = [], []
    for item in v["params"].get("paths", []):
        path = item if isinstance(item, str) else item["path"]
        signature = None if isinstance(item, str) else item.get("signature")
        r = http.request("GET", http.base + path, ctx)
        body = r.text[:5000] if r.status_code == 200 else ""
        hit = r.status_code == 200 and body != ref.text[:5000]
        if hit and signature:
            hit = bool(re.search(signature, body, re.I))
        details.append({"path": path, "status": r.status_code, "exposed": hit})
        if hit:
            exposed.append(path)
    return Observation(exposed, "GET sur une liste de chemins sensibles connus",
                       {"paths": details, "reference_404_status": ref.status_code})


@check("http", "directory_listing")
def directory_listing(ctx, v):
    """Pages d'index automatiques."""
    http: HTTPConnector = ctx.connector("http")
    pattern = re.compile(r"<title>\s*Index of /|Directory listing for|\[To Parent Directory\]", re.I)
    found, details = [], []
    for path in v["params"].get("paths", ["/"]):
        r = http.request("GET", http.base + path, ctx)
        hit = r.status_code == 200 and bool(pattern.search(r.text[:20000]))
        details.append({"path": path, "status": r.status_code, "listing": hit})
        if hit:
            found.append(path)
    return Observation(found, "Recherche de pages d'index automatiques", {"paths": details})


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


@check("http", "cms_version", custom_expected=True)
def cms_version(ctx, v):
    """Version du CMS (meta generator) comparée à `expected.min_versions`."""
    r, _ = homepage(ctx)
    gen = meta_generator(r.text) or r.headers.get("x-generator")
    if not gen:
        if re.search(r"/wp-content/|/wp-includes/", r.text):
            gen = "WordPress"
        else:
            raise NotApplicable("aucun CMS détecté")
    mins: dict[str, str] = v["expected"]["min_versions"]
    cms = next((c for c in mins if c.lower() in gen.lower()), None)
    ev = {"generator": gen, "min_versions": mins}
    if not cms:
        raise NotVerifiable(f"CMS « {gen} » non référencé dans la bibliothèque")
    m = re.search(r"\d+(\.\d+)+", gen)
    if not m:
        raise NotVerifiable(f"{cms} détecté mais version masquée (accès applicatif nécessaire)")
    ok = _ver(m.group(0)) >= _ver(mins[cms])
    return Observation(f"{cms} {m.group(0)}", "Détection passive (meta generator)", ev,
                       status=Status.COMPLIANT if ok else Status.NON_COMPLIANT,
                       message=f"version minimale attendue : {mins[cms]}")


@check("http", "mandatory_links")
def mandatory_links(ctx, v):
    """Liens obligatoires présents sur la page d'accueil (mentions légales, confidentialité)."""
    r, _ = homepage(ctx)
    found = [name for name, pat in v["params"].get("patterns", {}).items() if re.search(pat, r.text, re.I)]
    return Observation(found, "Recherche des liens obligatoires sur la page d'accueil", {"url": str(r.url)})


@check("http", "dangerous_methods")
def dangerous_methods(ctx, v):
    """Méthodes dangereuses annoncées (OPTIONS) ou acceptées (TRACE). Aucune écriture envoyée."""
    http: HTTPConnector = ctx.connector("http")
    banned = {m.upper() for m in v["params"].get("forbidden", ["TRACE", "TRACK", "PUT", "DELETE", "CONNECT"])}
    r = http.request("OPTIONS", http.base + "/", ctx)
    allow = {m.strip().upper() for m in (r.headers.get("allow", "") + ","
                                          + r.headers.get("access-control-allow-methods", "")).split(",") if m.strip()}
    t = http.request("TRACE", http.base + "/", ctx)
    enabled = sorted(allow & banned)
    if t.status_code == 200 and "TRACE" not in enabled:
        enabled.append("TRACE")
    return Observation(enabled, "Requêtes OPTIONS et TRACE", {"allow": sorted(allow), "trace_status": t.status_code})


@check("http", "error_leak")
def error_leak(ctx, v):
    """Fuites techniques dans les pages d'erreur (sans charge malveillante)."""
    http: HTTPConnector = ctx.connector("http")
    patterns = v["params"].get("patterns", [])
    probes = [f"/uniaudit-{secrets.token_hex(4)}", "/index.php?uniaudit[]=1"]
    leaks, details = set(), []
    for p in probes:
        r = http.request("GET", http.base + p, ctx)
        hits = [m for m in patterns if re.search(m, r.text[:50000], re.I)]
        details.append({"probe": p, "status": r.status_code, "matches": hits})
        leaks.update(hits)
    return Observation(sorted(leaks), "Pages d'erreur provoquées sans charge malveillante", {"probes": details})


@check("http", "login_form_protection")
def login_form_protection(ctx, v):
    """Formulaire de connexion : HTTPS, POST, jeton CSRF (sans soumission)."""
    if not ctx.params.get("login_url"):
        raise NotVerifiable("URL de la page de connexion non renseignée (paramètre login_url)")
    http: HTTPConnector = ctx.connector("http")
    r, _ = http.get_following(urljoin(http.base + "/", ctx.params["login_url"]), ctx)
    form = login_form(r.text, str(r.url))
    if form is None:
        raise NotVerifiable("formulaire de connexion introuvable")
    csrf = [n for n in form.hidden_fields() if re.search(r"csrf|token|nonce|authenticity", n, re.I)]
    facts = {
        "page_https": str(r.url).startswith("https://"),
        "action_https": form.action.startswith("https://"),
        "post_method": form.method == "post",
        "csrf_token": bool(csrf),
        "captcha": bool(re.search(r"captcha|recaptcha|hcaptcha|turnstile", r.text, re.I)),
    }
    missing = [k for k in ("page_https", "action_https", "post_method", "csrf_token") if not facts[k]]
    return Observation(missing, "Analyse du formulaire de connexion (sans soumission)",
                       {"url": str(r.url), "facts": facts, "fields": list(form.fields)})
