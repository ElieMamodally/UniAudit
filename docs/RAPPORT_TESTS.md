# Rapport de tests

Exécution du 07/12/2026 sur Windows 11, Python 3.12, PostgreSQL 16 (conteneur), Node 22.

| Suite | Tests | Résultat |
|---|---|---|
| `tests/unit/test_controls_mvp.py` : 34 contrôles MVP, conforme et non conforme, plus robustesse | 73 | ✅ |
| `tests/unit/test_engine_core.py` : garde-fou de commandes, YAML, évaluateur, SSRF, parsing, scoring | 46 | ✅ |
| `tests/unit/test_auth_flow.py` : AUTH-03…06 sur application simulée, plafond de tentatives | 9 | ✅ |
| `tests/integration/test_api_security.py` : authentification, CSRF, RLS, RBAC, secrets, refus de scan, ajout seul | 24 | ✅ |
| `tests/integration/test_audit_lifecycle.py` : cycle complet, assignation, rapports PDF, planification | 4 | ✅ |
| **Total** | **156** | **156 réussis** |

- Couverture des lignes (engine, connectors, api, worker) : **76 %**.
- Analyse statique : `ruff` sans erreur ; `mypy` sans erreur sur 47 fichiers.
- Bibliothèque : 46 contrôles (34 MVP), 2 profils, 7 référentiels, 5 règles de corrélation, toutes valides.
- Interface : compilation TypeScript stricte et build de production réussis. Vérification manuelle dans Chrome avec le compte lecteur de démonstration : connexion, tableau de bord (score plafonné, écarts prioritaires, tendance), menu filtré par rôle.

## Méthode
- Les tests unitaires des contrôles utilisent des cibles simulées (réponses SSH canoniques, `httpx.MockTransport`, résultat sslyze figé) : aucun trafic réseau. Les commandes simulées passent quand même par le garde-fou réel.
- Les tests d'intégration recréent une base dédiée et utilisent le **rôle applicatif réel** (sans BYPASSRLS) : l'isolation est donc testée au niveau de PostgreSQL, pas seulement dans le code.

## Non couvert automatiquement
- Exécution réelle contre le laboratoire Docker : faite le 14/12/2026, voir la dernière section (suite portée à 165 tests).
- Envoi SMTP réel (mode console vérifié).
- Tests de bout en bout du navigateur (Playwright prévu dans `tests/e2e`).

## Audit réel du laboratoire (14/12/2026)

Pile Docker complète (nginx, API, worker Celery, Redis, PostgreSQL) contre les trois cibles de `infra/lab/`.

| Vérification | Résultat |
|---|---|
| Audit demandé avant la preuve de propriété | refusé (409) sur les 3 cibles |
| Validation par fichier HTTP : mauvais puis bon jeton | refusée, puis acceptée |
| Audit des 3 cibles (70 contrôles) | terminé en 19 à 29 s, aucune erreur |
| Cycle SRV-01 : correction, deux contre-vérifications, défaut réintroduit | persistant → à vérifier → clos → rouvert, même ticket |
| Rapport d'audit PDF | généré en 8 à 12 s |

Défauts que les cibles simulées ne pouvaient pas révéler, corrigés et couverts par des tests (sauf le premier, de packaging) :
- le worker ne démarrait pas dans l'image Docker : dépendance `packaging` non déclarée ;
- une file indisponible laissait l'audit « en attente » et bloquait la cible ;
- AUTH-10 toujours conforme : `pgrep -f` trouvait sa propre ligne de commande ;
- SRV-07 conforme sans index de paquets ou en cas d'échec de la commande : désormais non vérifiable ;
- SRV-05 signalait le compte d'audit comme inactif.

Non couvert : mode `prod` derrière HTTPS, `beat`, SMTP réel, contrôles TLS positifs (le laboratoire n'a pas de HTTPS), serveurs dnf/yum.
