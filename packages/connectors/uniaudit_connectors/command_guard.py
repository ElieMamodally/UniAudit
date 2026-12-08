"""Garde-fou des commandes SSH : seules des commandes de lecture sont autorisées.

Principe « lecture seule » du CDC (§3.1, §20) : même si un fichier YAML est
modifié, le moteur refuse toute commande capable d'écrire ou d'exécuter
du code arbitraire sur la cible.
"""
from __future__ import annotations

import re
import shlex

BINAIRES_AUTORISES = {
    "awk", "cat", "chronyc", "command", "cut", "date", "dpkg", "dpkg-query", "dnf", "echo",
    "egrep", "find", "getent", "grep", "head", "id", "journalctl", "last", "lastlog",
    "ls", "ntpq", "pgrep", "ps", "rpm", "sed", "sort", "ss", "stat", "systemctl", "tail",
    "test", "timedatectl", "tr", "uname", "uniq", "wc", "yum", "apt-get", "apt", "zgrep",
    "zcat", "xargs", "basename", "true", "false", "printf", "readlink", "sha256sum", "ufw", "nft",
}

# Arguments interdits par binaire (actions d'écriture ou d'exécution)
ARGUMENTS_INTERDITS = {
    "find": {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"},
    "sed": {"-i", "--in-place", "w", "e"},
    "systemctl": {"start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask",
                  "kill", "edit", "set-property", "daemon-reload", "isolate", "reboot", "poweroff"},
    "apt-get": {"update", "clean", "autoclean", "source", "download", "build-dep", "changelog"},
    "apt": {"install", "remove", "purge", "upgrade", "full-upgrade", "autoremove", "update", "edit-sources"},
    "dnf": {"install", "remove", "upgrade", "update", "erase", "downgrade", "reinstall", "autoremove"},
    "yum": {"install", "remove", "upgrade", "update", "erase", "downgrade", "reinstall", "autoremove"},
    "journalctl": {"--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush"},
    "xargs": set(),
    "rpm": {"-e", "-i", "-U", "-F", "--erase", "--install", "--upgrade"},
    "dpkg": {"-i", "-r", "-P", "--install", "--remove", "--purge", "--configure"},
    "date": {"-s", "--set"},
    "timedatectl": {"set-time", "set-timezone", "set-ntp", "set-local-rtc"},
}

# Binaires dont seule une sous-commande de lecture est permise
SOUS_COMMANDES = {
    "ufw": {"status"},
    "nft": {"list"},
    "systemctl": {"is-active", "is-enabled", "is-failed", "status", "list-units", "list-timers", "show"},
}

# Ce que xargs peut lancer
XARGS_AUTORISES = {"stat", "ls", "cat", "grep", "basename", "readlink", "sha256sum", "wc"}

# apt-get n'est autorisé qu'en simulation
SIMULATION_OBLIGATOIRE = {"apt-get": {"-s", "--simulate", "--dry-run", "--just-print"}}

MOTIFS_INTERDITS = [
    (r"`", "substitution par accents graves"),
    (r"\$\(", "substitution de commande"),
    (r"<\(|>\(", "substitution de processus"),
    (r"(?<![0-9&])>>?(?!\s*/dev/null)", "redirection vers un fichier"),
    (r"\b(sh|bash|zsh|dash|python\d*|perl|ruby|php|node)\s+-c\b", "interpréteur"),
    (r"\bsystem\s*\(", "appel system() dans awk"),
    (r"\|\s*(sh|bash|zsh|dash)\b", "exécution via un shell"),
    (r"\n", "commande multi-lignes"),
]

SEPARATEURS = re.compile(r"\|\||&&|\||;")


class CommandRefused(ValueError):
    pass


def check_command(commande: str) -> None:
    """Lève CommandRefused si la commande n'est pas strictement en lecture."""
    if not commande or not commande.strip():
        raise CommandRefused("commande vide")
    # Les chaînes entre quotes (motifs grep, programmes awk) sont mises de côté :
    # elles ne doivent ni être découpées ni prises pour des redirections.
    chaines: list[str] = []

    def _mettre_de_cote(m: re.Match) -> str:
        chaines.append(m.group(0))
        return f"__Q{len(chaines) - 1}__"

    for motif, raison in MOTIFS_INTERDITS:
        if motif in (r"`", r"\$\(", r"\bsystem\s*\(", r"\n") and re.search(motif, commande):
            raise CommandRefused(f"{raison} interdite : {commande!r}")
    texte = re.sub(r"'[^']*'|\"[^\"]*\"", _mettre_de_cote, commande)
    # On neutralise les redirections autorisées avant contrôle
    texte = re.sub(r"[12]?>\s*/dev/null", " ", texte)
    texte = re.sub(r"2>&1", " ", texte)
    for motif, raison in MOTIFS_INTERDITS:
        if re.search(motif, texte):
            raise CommandRefused(f"{raison} interdite : {commande!r}")

    for segment in SEPARATEURS.split(texte):
        segment = re.sub(r"__Q(\d+)__", lambda m: chaines[int(m.group(1))], segment).strip()
        if not segment:
            continue
        # sous-shell de groupement « ( ... ) » : on retire les parenthèses
        segment = segment.strip("() ")
        if segment.startswith("!"):
            segment = segment[1:].strip()
        try:
            mots = shlex.split(segment)
        except ValueError as exc:
            raise CommandRefused(f"syntaxe invalide : {exc}") from exc
        if not mots:
            continue
        # affectations d'environnement en tête (LANG=C grep ...)
        while mots and re.fullmatch(r"[A-Z_][A-Z0-9_]*=\S*", mots[0]):
            mots = mots[1:]
        if not mots:
            continue
        binaire = mots[0].rsplit("/", 1)[-1]
        if binaire not in BINAIRES_AUTORISES:
            raise CommandRefused(f"binaire non autorisé : {binaire}")
        args = set(mots[1:])
        interdits = ARGUMENTS_INTERDITS.get(binaire, set()) & args
        if interdits:
            raise CommandRefused(f"argument interdit pour {binaire} : {', '.join(sorted(interdits))}")
        if binaire == "sed" and any(re.search(r"(^|;)\s*[0-9,$]*\s*[we]\b", a) for a in mots[1:] if not a.startswith("-")):
            raise CommandRefused("commande sed d'écriture ou d'exécution interdite")
        if binaire == "sed" and any(a.startswith("-i") for a in mots[1:]):
            raise CommandRefused("sed -i interdit")
        if binaire in SIMULATION_OBLIGATOIRE and not (args & SIMULATION_OBLIGATOIRE[binaire]):
            raise CommandRefused(f"{binaire} n'est autorisé qu'en simulation")
        if binaire in SOUS_COMMANDES:
            sous = next((m for m in mots[1:] if not m.startswith("-")), None)
            if sous not in SOUS_COMMANDES[binaire]:
                raise CommandRefused(f"{binaire} {sous} interdit (lecture seule)")
        if binaire == "xargs":
            cible = next((m for m in mots[1:] if not m.startswith("-")), None)
            if cible is None or cible.rsplit("/", 1)[-1] not in XARGS_AUTORISES:
                raise CommandRefused(f"xargs ne peut lancer que {sorted(XARGS_AUTORISES)}")
        if binaire == "command" and not (args & {"-v"}):
            raise CommandRefused("seul « command -v » est autorisé")
