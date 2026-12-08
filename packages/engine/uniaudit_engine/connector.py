"""Interface commune des connecteurs (CDC §8) et registre des checks.

Un connecteur se connecte à une cible et expose des *checks* nommés. Le YAML
référence un check par `verification.connector` + `verification.check` ; il ne
contient jamais de commande. Ajouter un contrôle d'un check existant = ajouter un
fichier YAML ; ajouter un nouveau check = une fonction décorée par `@check`.
"""
from __future__ import annotations

import importlib
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .network_guard import check_host
from .result import Observation

ACCESS_LEVELS = ["external", "test_account", "ssh_readonly", "org_data"]
ACCESS_LABELS_FR = {
    "external": "Externe",
    "test_account": "Compte de test",
    "ssh_readonly": "SSH lecture seule",
    "org_data": "Données de l'organisation",
}
TARGET_TYPES = ("linux", "web")


@dataclass
class Target:
    """Cible telle que vue par le moteur (aucune notion d'organisation ici)."""

    type: str  # "linux" | "web"
    address: str  # nom d'hôte/IP (linux) ou URL (web)
    access: dict[str, dict[str, Any]] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)
    name: str | None = None

    def available_levels(self) -> set[str]:
        levels = set(self.access)
        if self.type == "web":
            levels.add("external")
        return levels


@dataclass
class ExecutionOptions:
    request_delay_s: float = 0.2  # limitation de débit (CDC §10)
    timeout_s: float = 10.0
    max_login_attempts: int = 10  # plafond absolu (CDC §6 : 5 à 10 tentatives)
    max_requests: int = 300  # plafond de requêtes HTTP par cible et par exécution
    max_output_bytes: int = 200_000  # limite de sortie SSH
    allowed_cidrs: tuple[str, ...] = ()  # liste blanche réseau (laboratoire uniquement)
    user_agent: str = "UniAudit/0.1 (audit autorise, non intrusif)"


class Connector(ABC):
    name: str = "base"

    def __init__(self, target: Target, options: ExecutionOptions):
        self.target = target
        self.options = options

    def guard(self, host: str, port: int) -> list[str]:
        """Contrôle SSRF obligatoire avant toute connexion sortante."""
        return check_host(host, self.options.allowed_cidrs, port)

    @abstractmethod
    def connect(self) -> None: ...

    def close(self) -> None:
        return None


@dataclass
class CheckContext:
    target: Target
    options: ExecutionOptions
    params: dict[str, Any]
    connectors: dict[str, Connector] = field(default_factory=dict)
    cache: dict[str, Any] = field(default_factory=dict)

    def connector(self, name: str) -> Any:
        if name not in self.connectors:
            c = CONNECTORS[name](self.target, self.options)
            c.connect()
            self.connectors[name] = c
        return self.connectors[name]

    def pause(self) -> None:
        if self.options.request_delay_s:
            time.sleep(self.options.request_delay_s)

    def close(self) -> None:
        for c in self.connectors.values():
            try:
                c.close()
            except Exception:  # noqa: BLE001,S110 - la fermeture ne doit jamais masquer un résultat
                pass
        self.connectors.clear()


CheckFunction = Callable[[CheckContext, dict[str, Any]], Observation]


@dataclass
class CheckSpec:
    connector: str
    name: str
    fn: CheckFunction
    targets: tuple[str, ...]
    order: int = 0  # les checks susceptibles de verrouiller un compte passent en dernier
    custom_expected: bool = False  # le check interprète lui-même `expected`
    description: str = ""


CHECKS: dict[tuple[str, str], CheckSpec] = {}
CONNECTORS: dict[str, type[Connector]] = {}


def check(connector: str, name: str, targets: tuple[str, ...] = ("web",), order: int = 0,
          custom_expected: bool = False):
    def deco(fn: CheckFunction) -> CheckFunction:
        CHECKS[(connector, name)] = CheckSpec(connector, name, fn, targets, order, custom_expected,
                                              (fn.__doc__ or "").strip())
        return fn

    return deco


def register_connector(name: str):
    def deco(cls: type[Connector]) -> type[Connector]:
        cls.name = name
        CONNECTORS[name] = cls
        return cls

    return deco


def load_plugins() -> None:
    """Charge le paquet des connecteurs (enregistrement des checks)."""
    importlib.import_module("uniaudit_connectors")
