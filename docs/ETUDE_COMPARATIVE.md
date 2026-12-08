# Étude comparative

Positionnement d'UniAudit face aux familles d'outils qu'une PME peut envisager. Comparaison qualitative, fondée sur les fonctions publiquement documentées de chaque famille.

| Critère | Scanners de vulnérabilités (OpenVAS/Greenbone, Nessus, Qualys) | Durcissement hôte (Lynis, OpenSCAP) | SIEM / XDR (Wazuh…) | Tests web ponctuels (Observatory, testssl.sh, SSL Labs) | **UniAudit** |
|---|---|---|---|---|---|
| Cible principale | Équipes sécurité, inventaire de CVE | Administrateurs système | SOC, détection temps réel | Développeurs | **PME et e-commerce sans équipe sécurité** |
| Périmètre | Réseau, versions, CVE | Configuration d'un hôte | Événements, intégrité, conformité | En-têtes, TLS d'un site | Serveur Linux + site + parcours d'authentification, **par service métier** |
| Impact sur la cible | Scans actifs parfois intrusifs | Agent ou exécution locale | Agent permanent | Faible | **Lecture seule**, sans agent, débit limité, propriété validée |
| Résultat | Liste de vulnérabilités | Score de durcissement | Alertes | Note par site | **Constat d'audit** (situation, critère, risque, recommandation) |
| Preuves opposables | Rapports | Journal local | Journaux | Non | **Preuves SHA-256 en ajout seul**, archive avec manifeste |
| Suivi dans le temps | Oui | Limité | Oui | Non | Cycle des écarts (ouvert → clos après 2 conformes → rouvert), tickets |
| Référentiels | CVE, CIS | CIS, ANSSI | PCI, RGPD (règles) | Bonnes pratiques | ISO 27002, OWASP, RGPD, ePrivacy, LCEN, PCI DSS, ANSSI |
| Lecture direction | Faible | Faible | Faible | Moyenne | Score par service avec couverture, synthèse PDF |
| Multi-organisation | Selon l'édition | Non | Oui | Non | Oui, isolation RLS (cabinets, MSP) |

## Conclusion
UniAudit ne remplace ni un scanner de vulnérabilités ni un SIEM. Il occupe le créneau de l'**audit de conformité technique continu et explicable** : des contrôles peu nombreux mais justifiés, une preuve pour chacun, un constat compréhensible par la direction et un suivi jusqu'à la correction. Les outils ci-dessus restent complémentaires, en particulier le test d'intrusion pour la profondeur et le SIEM pour la détection.
