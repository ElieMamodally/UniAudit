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
- Exécution réelle contre le laboratoire Docker (`infra/lab`) : procédure manuelle décrite dans `INSTALLATION.md` §4.
- Envoi SMTP réel (mode console vérifié).
- Tests de bout en bout du navigateur (Playwright prévu dans `tests/e2e`).
