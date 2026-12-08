# UniAudit – Analyse du CDC et plan de réalisation

**Référence** : `Cahier_des_charges_UniAudit_v1.docx` (v1.0, stack arrêtée). Le rapport `UniAudit.pdf` sert de source détaillée (catalogue, maquettes).

## 1. Décisions prises

| Sujet | Décision | Justification (CDC) |
|---|---|---|
| Stack | Python 3.12, FastAPI, SQLAlchemy 2 + Alembic, PostgreSQL 16 (RLS), Celery + Redis, React + TS + Vite + Tailwind + shadcn/ui, WeasyPrint, sslyze, Paramiko, httpx | §0, stack arrêtée |
| Dépôt | `apps/{api,web,worker}`, `packages/{engine,connectors,shared}`, `library/`, `migrations/`, `tests/{unit,integration,security,e2e}`, `infra/` | §8.2 |
| Langue | Code, tables et clés YAML en anglais ; textes affichés, constats et rapports en français | §6.1, §9 |
| YAML | `connector` + `check` nommé + `expected` ; **aucune commande shell dans le YAML**. Les commandes SSH sont figées dans le connecteur, passent par une liste blanche, et les paramètres sont validés puis échappés | §6.1 |
| **34 contrôles MVP** | SRV-01…18 + WEB-01…16 (`mvp: true`). Ce sont les contrôles externes et Linux, dont les preuves sont reproductibles | §6, §20 |
| Catalogue complet | AUTH-01…12 fournis (`mvp: false`). AUTH-03…07 sont implémentés sur compte de test (httpx) ; les autres passent par des indicateurs de l'organisation (niveau 4), sinon « non vérifiable » | §6 |
| Sauvegarde (SRV-16) | Indicateur fourni (âge d'un fichier témoin déclaré) ; le contenu des sauvegardes n'est jamais lu | §6 |
| SSRF | Blocage localhost, réseaux privés, link-local, métadonnées ; résolution DNS à chaque exécution et à chaque redirection ; liste blanche `LAB_ALLOWED_CIDRS` réservée au laboratoire | §10 |
| Auth plateforme | Argon2id, session par cookie HttpOnly/Secure/SameSite + jeton CSRF, MFA TOTP obligatoire pour les administrateurs, limitation des tentatives, sessions révocables, réinitialisation par lien à usage unique | F-01, §10 |
| Multi-tenant | `organization_id` partout ; filtre applicatif + RLS (`app.current_org`) ; rôle par adhésion (un utilisateur peut être dans plusieurs organisations) | F-02 |
| Propriété | DNS TXT ou fichier HTTP ; jeton aléatoire **haché** en base, durée limitée ; contrôle dans l'API **et** dans le worker | F-04, §14 |
| Score | Formule §7.2 ; score « indisponible » (null) si rien de vérifiable ; plafond de 70 % si un écart de criticité 5 est ouvert | §7.2 |
| Tickets | Internes au MVP (assignation, échéance, commentaires) ; GLPI/Jira, Slack et collecteur distant hors MVP | §2, §20 |
| Preuves | Ajout seul (trigger + REVOKE), SHA-256 de la forme canonique JSON, manifeste SHA-256 pour l'export | F-08, F-11 |

Coquille du CDC : l'état « R ou vert » (§4.3) correspond à **Rouvert**.

## 2. Ordre d'exécution
1. Bibliothèque YAML (46 fiches, 2 profils, 5 règles, référentiels) + validation Pydantic.
2. Moteur (`packages/engine`) : chargeur, garde réseau SSRF, runner, évaluateur, résultats, CLI.
3. Connecteurs (`packages/connectors`) : ssh_linux, http, tls (sslyze), auth_flow, logs, org_data.
4. API (`apps/api`) : modèles, migration Alembic, RLS, auth/RBAC/MFA, routes `/api/v1`.
5. Services : propriété, secrets chiffrés, scoring, corrélation, écarts, constats, tickets, rapports PDF, export CSV/preuves, alertes e-mail.
6. Worker Celery : exécutions, planification, re-test, purge.
7. Front React (Tailwind + shadcn) : les 10 écrans du §12.
8. Docker Compose, laboratoire, seed de démonstration, CI, documentation.
9. Tests : un cas conforme et un cas non conforme pour chacun des 34 contrôles, isolation RLS, RBAC, refus de cible non validée, cycle des écarts, scoring.

## 3. État au 07/12/2026
Étapes 1 à 9 réalisées : voir `README.md`, `docs/RECETTE.md` et `docs/RAPPORT_TESTS.md` (156 tests réussis).
Reste hors MVP : intégrations GLPI/Jira et Slack, collecteur distant, SSO, tests E2E Playwright.
