# Guides par rôle

| Rôle | Peut | Ne peut pas |
|---|---|---|
| Administrateur d'organisation | tout gérer : membres, actifs, accès aux cibles, planifications, seuils, alertes, rétention | voir une autre organisation |
| Auditeur interne | valider la propriété, lancer des audits, qualifier les constats, assigner, générer tous les rapports, exporter les preuves, consulter le journal | gérer les membres, les accès secrets ou les planifications |
| Responsable technique | voir les écarts **qui lui sont assignés**, commenter, déclarer une correction, demander une contre-vérification, plan de correction technique | lancer un audit complet, modifier les actifs |
| Lecteur / direction | tableau de bord, services, inventaire, synthèse direction | voir les écarts détaillés ou les preuves |
| Auditeur externe (accès limité dans le temps) | résultats, preuves, export de l'archive de preuves, rapports d'audit et dossier externe | modifier quoi que ce soit, voir l'inventaire ou le journal |

La double authentification est obligatoire pour les administrateurs et les auditeurs internes.

## Administrateur d'organisation
1. **Inventaire → Ajouter un actif** : type, adresse, criticité (1 à 5), paramètres de contrôle (ports autorisés, membres sudo autorisés, URL de connexion, fichier témoin de sauvegarde…).
2. **Valider la propriété** (fiche de l'actif) : DNS TXT ou fichier `/.well-known/uniaudit-verification.txt`. Le jeton n'est affiché qu'une fois. Sans validation, aucun audit n'est possible ; changer l'adresse annule la validation.
3. **Niveaux d'accès** : compte SSH **dédié en lecture seule** (le compte `root` est refusé), compte de test applicatif, indicateurs déclarés. Les secrets sont chiffrés et jamais réaffichés ; enregistrer un nouveau secret révoque l'ancien.
4. **Services** : regrouper les actifs (frontal, hébergement, base de données) et cocher les caractéristiques « exposé à Internet », « paiement », « données personnelles » qui alimentent les corrélations.
5. **Audits → Planifier** (cron UTC, une exécution par heure au maximum).
6. **Administration** : seuils vert/orange, rétention, destinataires des alertes, membres (un auditeur externe a toujours une date d'expiration).

## Auditeur interne
- **Simulation** (fiche de l'actif) : liste des contrôles prévus et des accès manquants, sans aucune requête vers la cible.
- **Écarts** : chaque écart contient un constat rédigé automatiquement (situation, critère, risque, recommandation). « Qualifier » permet de le reformuler et de le valider ; une situation reformulée n'est plus réécrite par les audits suivants.
- **Risques corrélés** : confirmer ou contester (justification obligatoire).
- **Résultats et preuves** : chaque preuve affiche son empreinte SHA-256 et un contrôle d'intégrité ; la conservation légale l'exclut de la purge.
- **Contrôles** : désactiver un contrôle ou changer son poids exige une justification, tracée dans le journal.

## Responsable technique
1. **Écarts** : seuls vos écarts assignés apparaissent, avec leur échéance.
2. Lire la recommandation et la piste de correction, corriger, puis **Déclarer corrigé**.
3. **Contre-vérifier** : seul ce contrôle est réexécuté sur cet actif. Un écart passe « À vérifier » après un résultat conforme, puis « Clos » après deux résultats conformes consécutifs. S'il réapparaît, il est « Rouvert » sur la même fiche.

## Direction
Le **tableau de bord** donne le score global (avec sa couverture), les services et leur score, les écarts prioritaires et la tendance. Un service est plafonné à 70 % tant qu'un écart critique y est ouvert. La **synthèse direction** (PDF) reprend ces éléments et rappelle les limites.

## Auditeur externe
- **Résultats et preuves → Archive des preuves** : ZIP contenant un JSON canonique par preuve et un `manifest.json` (SHA-256 de chaque fichier, empreinte enregistrée lors de la collecte, contrôle d'intégrité). Vérification : `sha256sum evidence/<fichier>`.
- **Rapports → Vérifier un PDF reçu** : confirme qu'un rapport a bien été émis par la plateforme (comparaison d'empreinte).
