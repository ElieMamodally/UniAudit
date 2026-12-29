# Installation et exploitation

## 1. Production (Docker Compose)

Prérequis : Docker 24+, un nom de domaine et un certificat TLS (terminaison TLS devant le service `web` ou dans `infra/nginx/nginx.conf`).

1. `cp .env.example .env` puis renseigner :
   - `POSTGRES_PASSWORD`, `UNIAUDIT_APP_DB_PASSWORD` : mots de passe distincts et longs.
   - `UNIAUDIT_SESSION_SECRET` : `python -c "import secrets;print(secrets.token_urlsafe(48))"`.
   - `UNIAUDIT_SECRETS_KEY` (clé Fernet des secrets d'accès aux cibles) : `python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`. **À sauvegarder hors de la base** : sans elle, les accès SSH et comptes de test enregistrés sont illisibles.
   - `UNIAUDIT_IP_PSEUDONYMIZATION_SALT`, `UNIAUDIT_PUBLIC_URL`, `UNIAUDIT_FRONTEND_ORIGIN`, SMTP.
   - L'API refuse de démarrer en production (`UNIAUDIT_ENV=prod`) avec un secret de développement ou sans `UNIAUDIT_COOKIE_SECURE=true`.
2. `docker compose up -d --build`. Le service `migrate` applique les migrations Alembic (schéma, rôle `uniaudit_app`, RLS, triggers) avant le démarrage de l'API, du worker et de beat.
3. Créer l'administrateur plateforme : `docker compose exec api python scripts/seed_demo.py --password '…'` crée aussi des données de démonstration. En production, créer le compte puis supprimer les organisations de démonstration, ou insérer l'utilisateur via `psql`.
4. Première connexion : l'administrateur configure la double authentification (obligatoire pour les administrateurs et auditeurs).

### Sauvegarde et restauration
- Base : `docker compose exec postgres pg_dump -U postgres -Fc uniaudit > uniaudit.dump`.
- Fichiers : volume `storage` (rapports PDF ; leur SHA-256 est en base).
- Clé `UNIAUDIT_SECRETS_KEY` : coffre séparé.
- Restauration : `pg_restore -U postgres -d uniaudit --clean uniaudit.dump`, puis redémarrer `api`, `worker` et `beat`.

### Exploitation courante
- Santé : `GET /api/v1/health`.
- Journaux applicatifs : `docker compose logs api worker` (aucun secret n'y est écrit).
- Bibliothèque : après mise à jour des fiches YAML, l'administrateur plateforme clique « Synchroniser la bibliothèque » ; une fiche modifiée sans incrément de `version` est refusée.
- Rétention : purge quotidienne selon `retention_days` de chaque organisation ; les preuves sous conservation légale sont exclues.

## 2. Développement local

```bash
py -3.12 -m venv .venv && .venv/Scripts/python -m pip install -e ".[dev]"      # Windows
docker run -d --name uniaudit-pg-dev -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=uniaudit -p 55432:5432 postgres:16-alpine
docker run -d --name uniaudit-redis-dev -p 56379:6379 redis:7-alpine
.venv/Scripts/python -m alembic upgrade head
UNIAUDIT_CELERY_EAGER=true .venv/Scripts/python -m uvicorn uniaudit_api.main:app --port 8000
cd apps/web && npm ci && npm run dev          # http://localhost:5173 (proxy /api → :8000)
python scripts/seed_demo.py --simulate         # données de démonstration
```

`UNIAUDIT_CELERY_EAGER=true` exécute les audits dans le processus de l'API (pas besoin de worker en développement).

## 3. Tests

```bash
pytest -q                          # unitaires + intégration (PostgreSQL requis pour tests/integration)
UNIAUDIT_TEST_PG=localhost:55432 pytest tests/integration
ruff check apps packages tests scripts && mypy packages apps
uniaudit-engine --library library validate
```
Les tests d'intégration recréent une base `uniaudit_test` et s'y connectent avec le rôle applicatif réel (sans BYPASSRLS).

## 4. Laboratoire (cibles volontairement vulnérables)

```bash
python infra/lab/init_env.py        # crée infra/lab/.env (secrets aléatoires, ignoré par Git)
docker compose -p uniaudit-lab --env-file infra/lab/.env -f docker-compose.yml -f infra/lab/docker-compose.lab.yml up -d --build
```
Cibles sur le réseau isolé `172.30.0.0/24` : `http://lab-web` (site), `http://lab-login` (application de connexion, compte `test@lab.local` / `LabTest-2026`), `lab-linux` (SSH, compte `audit` / `AuditLab-2026`). L'API et le worker y sont autorisés par `UNIAUDIT_LAB_ALLOWED_CIDRS` ; les adresses link-local et de métadonnées cloud restent interdites.
Validation de propriété : méthode « fichier HTTP », puis écrire le jeton affiché dans `infra/lab/well-known/uniaudit-verification.txt`.
**Ne jamais exposer le laboratoire.**

## 5. CLI du moteur

```bash
uniaudit-engine --library library list --profile pme
uniaudit-engine --library library audit --web https://site.example --authorized --json
UNIAUDIT_SSH_PASSWORD=… uniaudit-engine --library library audit --linux srv.example --ssh-user audit --authorized
```
`--authorized` atteste que vous êtes autorisé à auditer la cible ; aucune requête n'est envoyée sans lui.
