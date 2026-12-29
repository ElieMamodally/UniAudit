"""Connecteur Linux : SSH en lecture seule (Paramiko).

Toutes les commandes sont figées dans ce module (jamais dans le YAML). Elles passent
en plus par le garde-fou `command_guard` (liste blanche de binaires en lecture).
Les paramètres de cible injectés sont validés par motif strict puis échappés.
Accès attendu : access["ssh_readonly"] = {username, port, private_key | password,
host_key_fingerprint?}. Mode "local" réservé aux tests et au collecteur.
"""
from __future__ import annotations

import io
import re
import shlex
import subprocess
import time
from typing import Any

from uniaudit_engine.connector import CheckContext, Connector, check, register_connector
from uniaudit_engine.evaluator import evaluate
from uniaudit_engine.result import NotVerifiable, Observation, Status

from .command_guard import check_command
from .guarded import connect_pinned

PERMISSION_DENIED = re.compile(r"permission denied|operation not permitted|must be root|not permitted", re.I)
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]{1,250}$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9@._-]{1,64}$")


def safe_path(value: Any) -> str:
    v = str(value or "")
    if not SAFE_PATH.match(v) or ".." in v:
        raise NotVerifiable(f"chemin refusé : {v!r}")
    return shlex.quote(v)


def safe_names(values: Any) -> list[str]:
    values = values if isinstance(values, list) else [values]
    for v in values:
        if not SAFE_NAME.match(str(v)):
            raise NotVerifiable(f"nom refusé : {v!r}")
    return [shlex.quote(str(v)) for v in values]


@register_connector("ssh")
class SSHConnector(Connector):
    host_fingerprint: str | None = None

    def connect(self) -> None:
        access = self.target.access.get("ssh_readonly")
        if access is None:
            raise NotVerifiable("aucun accès SSH en lecture seule fourni")
        self.mode = access.get("mode", "ssh")
        if self.mode == "local":
            self.client = None
            return
        import paramiko

        port = int(access.get("port", 22))
        ips = self.guard(self.target.address, port)
        self.client = paramiko.SSHClient()
        expected_fp = access.get("host_key_fingerprint")
        # Empreinte connue : vérification stricte. Premier contact : on l'enregistre (TOFU)
        # dans la preuve pour qu'elle soit épinglée par l'API aux exécutions suivantes.
        self.client.set_missing_host_key_policy(_PinnedPolicy(expected_fp))
        pkey = _load_key(access["private_key"], access.get("passphrase")) if access.get("private_key") else None
        # La connexion part vers l'adresse validée : pas de seconde résolution DNS (rebinding)
        sock = connect_pinned(self.target.address, port, ips, self.options.timeout_s)
        self.client.connect(
            hostname=self.target.address, port=port, username=access["username"],
            password=access.get("password"), pkey=pkey, timeout=self.options.timeout_s,
            banner_timeout=self.options.timeout_s, auth_timeout=self.options.timeout_s,
            allow_agent=False, look_for_keys=False, sock=sock,
        )
        transport = self.client.get_transport()
        if transport is not None:
            self.host_fingerprint = transport.get_remote_server_key().get_fingerprint().hex()

    def run(self, command: str) -> tuple[int, str, str]:
        check_command(command)
        limit = self.options.max_output_bytes
        if self.client is None:
            proc = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True,  # noqa: S603
                                  timeout=self.options.timeout_s * 3)
            return proc.returncode, proc.stdout[:limit], proc.stderr[:2000]
        _, stdout, stderr = self.client.exec_command(command, timeout=self.options.timeout_s * 3)
        out = stdout.read(limit).decode("utf-8", "replace")
        err = stderr.read(4000).decode("utf-8", "replace")
        return stdout.channel.recv_exit_status(), out, err

    def close(self) -> None:
        client = getattr(self, "client", None)
        if client is not None:
            client.close()


def _load_key(text: str, passphrase: str | None):
    import paramiko

    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase)
        except Exception:  # noqa: BLE001,S112 - on essaie le format suivant
            continue
    raise NotVerifiable("clé SSH illisible")


class _PinnedPolicy:
    def __init__(self, fingerprint: str | None):
        self.fp = fingerprint.replace(":", "").lower() if fingerprint else None

    def missing_host_key(self, client, hostname, key):
        if self.fp and key.get_fingerprint().hex() != self.fp:
            raise NotVerifiable("empreinte de l'hôte SSH différente de l'empreinte épinglée : connexion refusée")


def _exec(ctx: CheckContext, command: str) -> tuple[str, dict[str, Any]]:
    ssh: SSHConnector = ctx.connector("ssh")
    code, out, err = ssh.run(command)
    evidence = {"command": command, "exit_code": code, "stdout": out.strip()[:20000], "stderr": err.strip()[:1000],
                "host_key_fingerprint": ssh.host_fingerprint}
    if not out.strip() and PERMISSION_DENIED.search(err):
        raise NotVerifiable("droits insuffisants avec le compte en lecture seule")
    return out.strip(), evidence


def _method(cmd: str) -> str:
    return f"SSH lecture seule : {cmd}"


# --- SSH -------------------------------------------------------------------

SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "pubkeyauthentication": "yes", "permitemptypasswords": "no", "x11forwarding": "no",
                 "maxauthtries": "6"}
CMD_SSHD = "cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null"


def parse_sshd(text: str) -> dict[str, str]:
    """Première valeur rencontrée hors bloc Match (sémantique d'OpenSSH)."""
    values: dict[str, str] = {}
    in_match = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        if key == "match":
            in_match = True
            continue
        if in_match or len(parts) < 2:
            continue
        values.setdefault(key, parts[1].strip().strip('"').lower())
    return values


@check("ssh", "sshd_config", targets=("linux",), custom_expected=True)
def sshd_config(ctx: CheckContext, v: dict[str, Any]) -> Observation:
    """Valeurs effectives d'options sshd comparées à l'attendu par option."""
    out, ev = _exec(ctx, CMD_SSHD)
    if not out:
        raise NotVerifiable("configuration sshd illisible")
    conf = parse_sshd(out)
    expected: dict[str, dict] = v["expected"]
    observed, failures = {}, []
    for option, exp in expected.items():
        val = conf.get(option.lower(), SSHD_DEFAULTS.get(option.lower(), ""))
        observed[option] = val
        status, msg = evaluate(val, exp, ctx.params)
        if status != Status.COMPLIANT:
            failures.append(f"{option} : {msg}")
    ev["stdout"] = "\n".join(f"{k} {v}" for k, v in conf.items())  # options seulement, sans commentaires
    return Observation(observed, _method(CMD_SSHD), ev,
                       status=Status.NON_COMPLIANT if failures else Status.COMPLIANT,
                       message=" ; ".join(failures) or "options conformes")


# --- Comptes ---------------------------------------------------------------

CMD_EMPTY_PWD = "awk -F: '($2 == \"\") {print $1}' /etc/shadow"


@check("ssh", "empty_password_accounts", targets=("linux",))
def empty_password_accounts(ctx, v):
    """Comptes dont le champ mot de passe est vide (le hash n'est jamais remonté)."""
    ssh: SSHConnector = ctx.connector("ssh")
    code, out, err = ssh.run(CMD_EMPTY_PWD)
    if code != 0 and PERMISSION_DENIED.search(err):
        raise NotVerifiable("/etc/shadow illisible : ajouter le compte d'audit au groupe shadow (lecture seule)")
    accounts = [a for a in out.split() if a]
    return Observation(accounts, _method(CMD_EMPTY_PWD), {"command": CMD_EMPTY_PWD, "accounts": accounts})


CMD_PWD_POLICY = ("grep -hE '^[[:space:]]*minlen' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf"
                  " 2>/dev/null; grep -hE '^[[:space:]]*PASS_MIN_LEN' /etc/login.defs 2>/dev/null;"
                  " grep -hoE 'minlen=[0-9]+' /etc/pam.d/common-password /etc/pam.d/system-auth 2>/dev/null")


@check("ssh", "password_min_length", targets=("linux",))
def password_min_length(ctx, v):
    """Longueur minimale imposée (pwquality, PAM, login.defs) ; 0 si aucune politique."""
    out, ev = _exec(ctx, CMD_PWD_POLICY)
    lengths = [int(n) for n in re.findall(r"(?:minlen\s*=?\s*|PASS_MIN_LEN\s+)(\d+)", out, re.I)]
    value = max(lengths) if lengths else 0
    return Observation(value, _method("lecture pwquality.conf / login.defs / PAM"), ev)


CMD_PASSWD = "getent passwd"
CMD_LASTLOG = "lastlog -b {days}"


@check("ssh", "inactive_accounts", targets=("linux",))
def inactive_accounts(ctx, v):
    """Comptes humains (UID ≥ 1000, shell interactif) sans connexion depuis N jours."""
    days = int(ctx.params.get("inactive_days", 90))
    passwd, _ = _exec(ctx, CMD_PASSWD)
    humans = {line.split(":")[0] for line in passwd.splitlines()
              if line.count(":") >= 6 and int(line.split(":")[2] or 0) >= 1000
              and not re.search(r"(nologin|false|sync)$", line.split(":")[6]) and line.split(":")[0] != "nobody"}
    cmd = CMD_LASTLOG.format(days=days)
    out, ev = _exec(ctx, cmd)
    if not out:
        raise NotVerifiable("lastlog indisponible sur cette distribution")
    stale = sorted({line.split()[0] for line in out.splitlines()[1:] if line.split() and line.split()[0] in humans})
    allowed = set(ctx.params.get("inactive_accounts_allowed", []))
    # Le compte d'audit est utilisé à l'instant, mais une session SSH sans terminal n'alimente pas lastlog
    allowed.add((ctx.target.access.get("ssh_readonly") or {}).get("username"))
    stale = [a for a in stale if a not in allowed]
    return Observation(stale, _method(cmd), {**ev, "stdout": "", "human_accounts": len(humans), "inactive": stale})


@check("ssh", "privileged_group_members", targets=("linux",))
def privileged_group_members(ctx, v):
    """Membres des groupes d'administration (sudo, wheel, admin)."""
    groups = safe_names(v["params"].get("groups", ["sudo", "wheel", "admin"]))
    cmd = "getent group " + " ".join(groups)
    out, ev = _exec(ctx, cmd)
    members = sorted({m for line in out.splitlines() for m in line.split(":")[-1].split(",") if m.strip()})
    return Observation(members, _method(cmd), {**ev, "members": members})


# --- Correctifs ------------------------------------------------------------

# --with-new-pkgs : sans lui, les correctifs du noyau (nouveau paquet) ne sont pas listés
CMD_APT_SIM = "apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade"
CMD_APT_INDEX = ("stat -c %Y /var/lib/apt/lists/*_Packages* 2>/dev/null | wc -l;"
                 " stat -c %Y /var/lib/apt/lists /var/lib/apt/lists/*_InRelease"
                 " /var/lib/apt/periodic/update-success-stamp 2>/dev/null | sort -n | tail -n 1")
CMD_DNF_SEC = "dnf -q updateinfo list --security"
CMD_YUM_SEC = "yum -q updateinfo list security"
APT_INDEX_MAX_DAYS = 7
CMD_PKG = "command -v apt-get || command -v dnf || command -v yum"


def _package_manager(ctx) -> str:
    out, _ = _exec(ctx, CMD_PKG)
    if not out:
        raise NotVerifiable("gestionnaire de paquets non reconnu")
    return out.rsplit("/", 1)[-1]


@check("ssh", "pending_security_updates", targets=("linux",))
def pending_security_updates(ctx, v):
    """Nombre de mises à jour de sécurité en attente (simulation, aucune installation).

    « Zéro » n'est une preuve que si la commande a réussi et si l'index des paquets est
    présent et récent ; sinon le contrôle est non vérifiable, jamais conforme."""
    pm = _package_manager(ctx)
    cmd = {"apt-get": CMD_APT_SIM, "dnf": CMD_DNF_SEC}.get(pm, CMD_YUM_SEC)
    ssh: SSHConnector = ctx.connector("ssh")
    code, out, _ = ssh.run(cmd)
    if code != 0:
        raise NotVerifiable(f"simulation des mises à jour impossible ({pm}, code {code})")
    lines = [line for line in out.splitlines() if line.strip()]
    evidence: dict[str, Any] = {"command": cmd, "package_manager": pm}
    if pm == "apt-get":
        lines = [line for line in lines if line.startswith("Inst ") and "security" in line.lower()]
        if not lines:
            index = _exec(ctx, CMD_APT_INDEX)[0].split()
            if len(index) < 2 or index[0] == "0":
                raise NotVerifiable("index des paquets absent : lancer « apt-get update » sur le serveur")
            age = int((time.time() - int(index[1])) // 86400)
            evidence["index_age_days"] = age
            if age > APT_INDEX_MAX_DAYS:
                raise NotVerifiable(f"index des paquets vieux de {age} jours : lancer « apt-get update » sur le serveur")
    return Observation(len(lines), _method(cmd) + " (simulation)", {**evidence, "count": len(lines)})


CMD_LAST_UPDATE = ("stat -c %Y /var/log/apt/history.log /var/log/dnf.rpm.log /var/log/yum.log"
                   " /var/lib/dpkg/status 2>/dev/null | sort -n | tail -n 1")


@check("ssh", "days_since_last_update", targets=("linux",))
def days_since_last_update(ctx, v):
    """Jours écoulés depuis la dernière opération du gestionnaire de paquets."""
    out, ev = _exec(ctx, CMD_LAST_UPDATE)
    if not out.isdigit():
        raise NotVerifiable("aucun journal de mise à jour lisible")
    days = int((time.time() - int(out)) // 86400)
    return Observation(days, _method(CMD_LAST_UPDATE), {**ev, "days": days})


# --- Réseau et services ----------------------------------------------------

CMD_FIREWALL = ("systemctl is-active ufw firewalld nftables 2>/dev/null;"
                " ufw status 2>/dev/null | head -n 1; nft list ruleset 2>/dev/null | grep -c 'hook input'")


@check("ssh", "firewall_status", targets=("linux",))
def firewall_status(ctx, v):
    """Pare-feu actif : service ufw/firewalld/nftables actif ou règles d'entrée présentes."""
    ssh: SSHConnector = ctx.connector("ssh")
    _, out, err = ssh.run(CMD_FIREWALL)
    lines = [line.strip().lower() for line in out.splitlines() if line.strip()]
    active = "active" in lines or any(line.startswith("status: active") for line in lines) or \
        any(line.isdigit() and int(line) > 0 for line in lines)
    return Observation("active" if active else "inactive", _method(CMD_FIREWALL),
                       {"command": CMD_FIREWALL, "stdout": out.strip()})


CMD_PORTS = "ss -Htuln"


def parse_listening_ports(text: str, include_loopback: bool = False) -> list[str]:
    ports = set()
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        local = cols[4]
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if not include_loopback and (addr.startswith("127.") or addr == "::1"):
            continue
        if port.isdigit():
            ports.add(int(port))
    return [str(p) for p in sorted(ports)]


@check("ssh", "listening_ports", targets=("linux",))
def listening_ports(ctx, v):
    """Ports en écoute sur des interfaces non locales."""
    out, ev = _exec(ctx, CMD_PORTS)
    ports = parse_listening_ports(out)
    return Observation(ports, _method(CMD_PORTS), {**ev, "ports": ports})


def _active_units(ctx, names: list[str]) -> tuple[list[str], dict[str, Any]]:
    quoted = safe_names(names)
    cmd = "systemctl is-active " + " ".join(quoted) + " 2>/dev/null"
    ssh: SSHConnector = ctx.connector("ssh")
    _, out, _ = ssh.run(cmd)
    states = out.split()
    active = [n for n, s in zip(names, states, strict=False) if s == "active"]
    evidence = {"command": cmd, "states": dict(zip(names, states, strict=False))}
    if not states:  # pas de systemd (conteneur) : repli sur la liste des processus
        cmd2 = "ps -eo comm="
        _, procs, _ = ssh.run(cmd2)
        running = set(procs.split())
        active = [n for n in names if n.split(".")[0] in running or n.split(".")[0] + "d" in running]
        evidence.update({"fallback": cmd2, "processes_matched": active})
    return active, evidence


@check("ssh", "active_services", targets=("linux",))
def active_services(ctx, v):
    """Liste des services actifs parmi `params.services`."""
    names = v["params"].get("services", [])
    active, ev = _active_units(ctx, names)
    return Observation(active, "SSH lecture seule : systemctl is-active", ev)


@check("ssh", "any_service_active", targets=("linux",))
def any_service_active(ctx, v):
    """Premier service actif parmi `params.services` (vide si aucun)."""
    names = v["params"].get("services", [])
    active, ev = _active_units(ctx, names)
    return Observation(active[0] if active else "", "SSH lecture seule : systemctl is-active", ev)


CMD_LOGROTATE = ("test -f /etc/logrotate.conf && echo conf; ls /etc/logrotate.d 2>/dev/null | wc -l;"
                 " ls /etc/cron.daily/logrotate 2>/dev/null; systemctl is-enabled logrotate.timer 2>/dev/null")


@check("ssh", "logrotate_configured", targets=("linux",))
def logrotate_configured(ctx, v):
    """logrotate configuré et planifié (cron ou timer systemd)."""
    out, ev = _exec(ctx, CMD_LOGROTATE)
    lines = out.splitlines()
    configured = "conf" in lines
    scheduled = any("cron.daily/logrotate" in x or x.strip() == "enabled" for x in lines)
    return Observation(configured and scheduled, _method(CMD_LOGROTATE),
                       {**ev, "configured": configured, "scheduled": scheduled})


# --- Fichiers --------------------------------------------------------------

@check("ssh", "file_permissions", targets=("linux",), custom_expected=True)
def file_permissions(ctx, v):
    """Mode, propriétaire et groupe d'un fichier sensible."""
    path = safe_path(v["params"]["path"])
    cmd = f"stat -c '%a %U %G' {path}"
    out, ev = _exec(ctx, cmd)
    if not out:
        raise NotVerifiable(f"{v['params']['path']} introuvable")
    mode, owner, group = out.split()
    exp = v["expected"]
    issues = []
    if int(mode, 8) & ~int(str(exp.get("max_mode", "640")), 8):
        issues.append(f"mode {mode} plus permissif que {exp.get('max_mode', '640')}")
    if exp.get("owner") and owner != exp["owner"]:
        issues.append(f"propriétaire {owner} au lieu de {exp['owner']}")
    if exp.get("groups") and group not in exp["groups"]:
        issues.append(f"groupe {group} non admis")
    return Observation(out, _method(cmd), ev, status=Status.NON_COMPLIANT if issues else Status.COMPLIANT,
                       message=" ; ".join(issues) or "permissions conformes")


@check("ssh", "file_age_days", targets=("linux",))
def file_age_days(ctx, v):
    """Âge en jours d'un fichier témoin déclaré par l'organisation (ex. fin de sauvegarde).
    Le contenu du fichier n'est jamais lu."""
    param = v["params"].get("path_param", "backup_marker_path")
    if not ctx.params.get(param):
        raise NotVerifiable(f"indicateur non fourni : paramètre {param}")
    path = safe_path(ctx.params[param])
    cmd = f"stat -c %Y {path}"
    out, ev = _exec(ctx, cmd)
    if not out.isdigit():
        raise NotVerifiable("fichier témoin introuvable")
    days = int((time.time() - int(out)) // 86400)
    return Observation(days, _method(cmd), {**ev, "days": days})


@check("ssh", "log_events_count", targets=("linux",))
def log_events_count(ctx, v):
    """Nombre d'événements sensibles dans le journal applicatif déclaré (comptage uniquement)."""
    if not ctx.params.get("app_log_path"):
        raise NotVerifiable("journal applicatif non déclaré (paramètre app_log_path)")
    path = safe_path(ctx.params["app_log_path"])
    counts: dict[str, int] = {}
    for event in v["params"].get("events", ["login", "logout", "password", "email"]):
        name = safe_names(event)[0]
        cmd = f"tail -n 20000 {path} | grep -ci {name}"
        out, _ = _exec(ctx, cmd)
        counts[event] = int(out or 0)
    missing = [e for e, n in counts.items() if n == 0]
    return Observation(missing, f"SSH lecture seule : comptage d'événements dans {ctx.params['app_log_path']}",
                       {"counts": counts})
