# UniAudit

Plateforme SaaS multi-organisation d'**audit de sécurité continu** pour PME et sites e-commerce.
Elle vérifie automatiquement des serveurs Linux, des sites et des applications web (lecture seule),
conserve des preuves horodatées et infalsifiables, suit les écarts jusqu'à leur correction et
produit des rapports PDF pour la direction, les équipes techniques et les auditeurs.

> Référence : `Cahier_des_charges_UniAudit_v1.docx` (v1.0). Décisions et plan : [docs/PLAN.md](docs/PLAN.md).

## Ce qui est livré

| Bloc | Contenu |
|---|---|
| Bibliothèque | 46 fiches YAML versionnées (34 MVP : SRV-01…18, WEB-01…16 ; AUTH-01…12), 7 référentiels, profils PME et e-commerce, 5 règles de corrélation. Aucune commande shell dans le YAML. |
| Moteur | `packages/engine` : chargement validé (Pydantic strict), garde SSRF, exécution, évaluation, scoring, CLI `uniaudit-engine`. |
| Connecteurs | SSH lecture seule (liste blanche de commandes, empreinte d'hôte épinglée), HTTP, TLS (sslyze), parcours d'authentification (10 échecs maximum), journaux, indicateurs déclarés. |
| API | FastAPI `/api/v1` (56 routes) : sessions + CSRF, MFA TOTP, RBAC 5 rôles, propriété DNS/HTTP, secrets chiffrés, audits, écarts/constats/tickets, corrélations, rapports WeasyPrint, exports CSV et preuves (manifeste SHA-256), journal. |
| Données | PostgreSQL 16, **RLS** sur toutes les tables métier, rôle applicatif sans BYPASSRLS, preuves et journal en ajout seul (REVOKE + trigger), purge contrôlée hors conservation légale. |
| Worker | Celery + Redis : audits, planifications cron, purge, expiration des validations de propriété. |
| Interface | React + TypeScript + Tailwind : connexion/MFA, tableau de bord, services, inventaire, actif, audits, résultats et preuves, écarts et constat, rapports, contrôles, administration, plateforme. |
| Exploitation | Docker Compose (postgres, redis, migrate, api, worker, beat, web/nginx), laboratoire vulnérable, données de démonstration, CI GitHub Actions. |

## Démarrage rapide (Docker)

```bash
cp .env.example .env        # renseigner les secrets (voir docs/INSTALLATION.md)
docker compose up -d --build
docker compose exec api python scripts/seed_demo.py --simulate
# → http://localhost:8080
```

Développement local, tests et laboratoire : [docs/INSTALLATION.md](docs/INSTALLATION.md).
Déploiement Render (gratuit ou payant) : [docs/DEPLOIEMENT_RENDER.md](docs/DEPLOIEMENT_RENDER.md).

## Documentation

- [Installation et exploitation](docs/INSTALLATION.md)
- [Guides par rôle](docs/GUIDES.md)
- [Écrire une fiche de contrôle](docs/CONTROLES.md)
- [Sécurité de la plateforme](docs/SECURITE.md)
- [Matrice de recette](docs/RECETTE.md) · [Rapport de tests](docs/RAPPORT_TESTS.md)
- [Étude comparative](docs/ETUDE_COMPARATIVE.md)

## Limites (à rappeler dans tout livrable)

UniAudit couvre les contrôles **techniques automatisables**. Il ne remplace ni un test d'intrusion,
ni l'audit de gouvernance et des processus. Les contrôles non vérifiables sont exclus du score :
le taux de couverture se lit toujours avec le score. Les rattachements aux référentiels ne valent
pas certification.
