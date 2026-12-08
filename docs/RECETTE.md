# Matrice de recette

Statut : ✅ couvert par un test automatisé · 🔎 vérifié manuellement (interface) · ⏳ hors MVP (CDC §20).

| Exigence (CDC) | Critère d'acceptation | Preuve | Statut |
|---|---|---|---|
| F-01 Authentification | Argon2id, message d'erreur unique, verrouillage après 5 échecs | `test_login_wrong_password_is_generic_and_locks` | ✅ |
| F-01 MFA | MFA exigée pour les rôles privilégiés | `test_mfa_required_for_privileged_roles` ; écran de configuration QR | ✅ 🔎 |
| F-01 Sessions / CSRF | Requête modifiante sans jeton CSRF refusée | `test_session_and_csrf` | ✅ |
| F-02 Multi-organisation | Aucune donnée d'une autre organisation, même sans filtre applicatif | `test_rls_blocks_queries_without_filter`, `test_cross_organization_access_is_404`, `test_object_of_other_org_is_404`, `test_app_role_has_no_bypassrls` | ✅ |
| F-02 RBAC | Matrice des 5 rôles (positif et négatif) | `test_rbac_matrix` (12 cas) ; `test_tech_lead_sees_only_assigned` | ✅ |
| F-03 Inventaire et services | Création, rattachement actif/service, criticité, étiquettes | `test_full_lifecycle` (fixture `site`) ; écrans Inventaire, Services | ✅ 🔎 |
| F-04 Propriété | Jeton incorrect refusé, jeton correct accepté ; aucun scan sans validation et aucune requête émise | `test_full_lifecycle`, `test_audit_refused_for_unvalidated_target`, `test_scheduled_dispatch_skips_unvalidated` | ✅ |
| F-05 Accès aux cibles | Secrets chiffrés, jamais renvoyés ni journalisés ; `root` refusé | `test_credentials_are_never_returned` | ✅ |
| F-06 Bibliothèque | 46 fiches validées, schéma strict, injection de commande refusée | `uniaudit-engine validate` (CI), tests `test_engine_core` (garde-fou, YAML) | ✅ |
| F-07 Exécution | Chacun des 34 contrôles MVP : cas conforme et non conforme | `test_controls_mvp.py` (68 cas + robustesse) | ✅ |
| F-07 Lecture seule / garde-fou | Commandes hors liste blanche refusées | `test_engine_core` (garde-fou accepte / refuse) | ✅ |
| F-07 AUTH | 10 tentatives maximum par exécution | `test_auth_flow` | ✅ |
| F-08 Preuves | SHA-256, ajout seul (UPDATE/DELETE refusés au rôle applicatif) | `test_evidence_and_journal_are_append_only` ; archive vérifiée dans `test_full_lifecycle` | ✅ |
| F-09 Écarts | Pas de doublon sur 7 exécutions ; à vérifier puis clos après 2 conformes ; réouverture sur la même fiche | `test_full_lifecycle` | ✅ |
| F-09 Corrélation | COR-03 déclenchée (WEB-05 + service paiement) | `test_full_lifecycle` | ✅ |
| F-10 Constats | Situation, critère, risque, recommandation renseignés | `test_full_lifecycle` | ✅ |
| §7.2 Score | Formule, « indisponible », plafond 70 %, seuils | `test_engine_core` (scoring, bandes), `test_full_lifecycle` (plafond) | ✅ |
| F-11 Rapports | 4 types rendus, mentions périmètre/couverture/limites, PDF valide | `test_report_rendering` | ✅ |
| F-11 Exports | CSV et archive de preuves avec manifeste vérifiable | `test_full_lifecycle` | ✅ |
| F-12 Alertes e-mail | Écart critique, audit en échec, certificat | `notifications.after_run` (mode console en développement) | 🔎 |
| Planification | Cron validé, fréquence ≤ 1/h, cibles non validées ignorées | `test_scheduled_dispatch_skips_unvalidated` | ✅ |
| Journal d'audit | Refus de scan journalisé | `test_audit_refused_for_unvalidated_target` | ✅ |
| En-têtes de sécurité | CSP, X-Frame-Options, nosniff | `test_security_headers` | ✅ |
| Intégrations GLPI/Jira, Slack, collecteur distant, SSO | — | — | ⏳ |
