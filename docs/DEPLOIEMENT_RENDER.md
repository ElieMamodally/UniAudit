# Déploiement Render

Deux Blueprints : **`render.yaml` (gratuit)**, décrit ci-dessous, et `render.paid.yaml` (payant), décrit ensuite.

## Version gratuite
Un service web unique (interface, API, audits et planifications) et une base PostgreSQL. Ni Redis, ni worker séparé, ni disque : les audits s'exécutent dans l'API et les PDF sont stockés en base.

### Mise en place
1. Pousser le dépôt sur GitHub.
2. Dans Render : **New > Blueprint**, choisir le dépôt. Render lit `render.yaml`.
3. Saisir `UNIAUDIT_BOOTSTRAP_ADMIN_EMAIL` (e-mail du premier administrateur). Les autres secrets sont générés.
4. Appliquer, puis attendre que le service `uniaudit` soit *Live*.
5. Onglet **Environment** du service : copier `UNIAUDIT_BOOTSTRAP_ADMIN_PASSWORD`, se connecter sur `/connexion` et configurer la double authentification.
6. Copier `UNIAUDIT_SECRETS_KEY` dans un gestionnaire de mots de passe : sans elle, les accès aux cibles et les secrets MFA sont indéchiffrables.
7. Supprimer `UNIAUDIT_BOOTSTRAP_ADMIN_PASSWORD` : il ne sert qu'à créer le premier compte.

### Limites du plan gratuit
- **La base expire 30 jours après sa création**, puis est supprimée après 14 jours de grâce, sans sauvegarde. Pour durer : passer la base en payant, ou renseigner `UNIAUDIT_DATABASE_ADMIN_URL` et `UNIAUDIT_DATABASE_URL` avec un PostgreSQL externe.
- **Mise en veille après 15 minutes** sans visite ; réveil en une minute environ. Une planification échue pendant la veille se lance au réveil suivant.
- Un audit interrompu par un redémarrage est marqué en échec ; il suffit de le relancer.
- **Ports SMTP 25, 465 et 587 bloqués.** Sans e-mail, le lien d'invitation s'affiche à l'écran pour être transmis, mais la réinitialisation du mot de passe est impossible. Utiliser un fournisseur acceptant le port 2525 (`UNIAUDIT_SMTP_HOST`, `UNIAUDIT_SMTP_PORT=2525`, `UNIAUDIT_SMTP_USER`, `UNIAUDIT_SMTP_PASSWORD`, `UNIAUDIT_SMTP_FROM`).
- Une seule instance : ne pas augmenter le nombre d'instances dans ce mode.

### Démarrage (`python -m uniaudit_api.start`)
Applique les migrations, puis utilise le rôle PostgreSQL dédié `uniaudit_app` si l'hébergeur a permis de le créer ; l'URL du propriétaire est alors retirée de l'environnement du serveur. Sinon, repli sur le rôle unique non-superuser avec RLS `FORCE`. Le journal indique le cas retenu : « rôle applicatif dédié » ou « rôle unique ».

# Version payante (`render.paid.yaml`)
Dans Render, indiquer `render.paid.yaml` comme *Blueprint Path*.

## Architecture déployée
- `uniaudit-web` (Docker/nginx) : landing page + SPA, reverse proxy `/api/*` vers l'API sur le réseau privé Render.
- `uniaudit-api` (Docker/FastAPI) : API + migrations `alembic upgrade head` en pre-deploy + disque persistant `/data` pour les rapports PDF.
- `uniaudit-worker` (Docker/Celery) : exécution des audits.
- `uniaudit-beat` (Docker/Celery beat) : planifications/purge.
- `uniaudit-db` (Postgres 16 Render) + `uniaudit-redis` (Key Value Render).

Toutes les ressources sont dans la région `frankfurt` et isolées du public (`ipAllowList: []`) : elles communiquent via le réseau privé Render.

## Mise en place
1. Pousser le dépôt sur GitHub/GitLab.
2. Dans Render : **New + > Blueprint** puis sélectionner le repo avec `render.paid.yaml` comme *Blueprint Path*.
3. Renseigner **uniquement sur `uniaudit-api`** les 3 variables marquées `sync: false` :

| Variable | Valeur |
|---|---|
| `UNIAUDIT_SECRETS_KEY` | `python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"` (clé Fernet, à conserver hors base) |
| `UNIAUDIT_PUBLIC_URL` | URL publique du front, ex. `https://uniaudit-web.onrender.com` |
| `UNIAUDIT_FRONTEND_ORIGIN` | même URL que `UNIAUDIT_PUBLIC_URL` (origines CORS, séparées par des virgules si plusieurs) |

> `UNIAUDIT_SESSION_SECRET` et `UNIAUDIT_IP_PSEUDONYMIZATION_SALT` sont générés par Render.
> `UNIAUDIT_DATABASE_*` et `UNIAUDIT_REDIS_URL` sont injectés depuis les ressources managées.
> Worker et beat récupèrent tous les secrets de `uniaudit-api` par référence (`fromService`) : aucune saisie en triple.

4. Déployer. Le pre-deploy de l'API applique les migrations (schéma, RLS `FORCE`, triggers, ajout seul). L'API refuse de démarrer en prod si les secrets ou `UNIAUDIT_COOKIE_SECURE` manquent.

## Isolation des données sur Render
Render Postgres fournit un rôle propriétaire **non-superuser** (ici `uniaudit_owner`) et peut refuser `CREATE ROLE` à ce rôle. La migration 0002 tente néanmoins de créer le rôle applicatif dédié `uniaudit_app` (sans `BYPASSRLS`) ; si l'hébergeur refuse, elle retombe proprement sur le rôle propriétaire. `UNIAUDIT_ALLOW_SINGLE_ROLE=true` autorise explicitement ce repli : l'API garde l'URL de connexion Render (aucune dérivation vers `uniaudit_app`).

Dans les deux cas, **RLS `FORCE ROW LEVEL SECURITY` reste actif sur toutes les tables métier** et les triggers d'ajout seul sur `evidence` et `audit_logs` sont installés. L'application pousse le contexte `app.current_org` à chaque transaction (`apps/api/uniaudit_api/db.py`).

Pour une séparation stricte des rôles sur Render, créer un second utilisateur Postgres via le dashboard Render (*Credential Rotation > Add new user*), lui attribuer uniquement les droits applicatifs, puis renseigner explicitement `UNIAUDIT_DATABASE_URL` et passer `UNIAUDIT_ALLOW_SINGLE_ROLE=false` sur les 3 services Python.

## Après le premier déploiement
- Créer le premier administrateur plateforme (Shell Render sur `uniaudit-api`) :
  ```bash
  python - <<'PY'
  from uniaudit_api.db import new_session
  from uniaudit_api.models import User
  from uniaudit_api.security import hash_password
  db = new_session(platform=True)
  db.add(User(email="admin@example.org", full_name="Admin", password_hash=hash_password("MotDePasseFort123!"), is_platform_admin=True))
  db.commit(); print('ok')
  PY
  ```
- Se connecter sur `/connexion` (la page `/` affiche la landing page publique), puis configurer la MFA (obligatoire pour les admins/auditeurs).

## Notes de sécurité
- `UNIAUDIT_COOKIE_SECURE=true` est requis (HTTPS Render). Ne jamais committer de secrets.
- Les en-têtes de sécurité (CSP, HSTS, nosniff, anti-iframe, Referrer-Policy, Permissions-Policy) sont posés par nginx et l'API ; OpenAPI est désactivé en production.
- Le garde SSRF refuse localhost, réseaux privés, link-local et métadonnées cloud. Toute cible, y compris en `*.onrender.com`, exige en plus une preuve de propriété.
- `UNIAUDIT_SECRETS_KEY` chiffre les secrets d'accès aux cibles : sauvegardez-la hors base (perte = secrets cibles irrécupérables).
- Les PDF sont stockés sur le disque persistant `uniaudit-reports` monté sur `/data` de `uniaudit-api` (`UNIAUDIT_STORAGE_DIR=/data`). Pour une haute disponibilité multi-instances, migrer vers un stockage objet externe.
- Pour un domaine personnalisé, mettre à jour `UNIAUDIT_PUBLIC_URL` et `UNIAUDIT_FRONTEND_ORIGIN` sur `uniaudit-api` puis redéployer (worker et beat suivent par référence).
