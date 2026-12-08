# Écrire une fiche de contrôle

Une fiche est un fichier `library/controls/<cible>/<ID>.yaml` dont le nom est égal à l'identifiant. Le schéma est strict : toute clé inconnue est refusée.

```yaml
id: WEB-02                 # ^(SRV|WEB|AUTH)-\d{2}$
version: 2                 # à incrémenter à chaque modification
title: En-têtes de sécurité HTTP
target: web                # linux | web
access_level: external     # external | test_account | ssh_readonly | org_data
severity: 3                # 1 à 5 (5 = critique : plafonne le score du service)
weight: 3                  # 1 à 10 (surchargeable par profil et par organisation)
mvp: true
frameworks: { owasp: [A05], anssi: ["R12"] }
verification:
  connector: http          # connecteur enregistré
  check: required_headers  # check nommé, codé en Python : aucun shell dans le YAML
  expected: [strict-transport-security, x-content-type-options, content-security-policy]
  params: {}
criterion: …
risk: …
recommendation: …
remediation_hint: …        # facultatif
```

## Évaluation de `expected`
Opérateurs : `equals`, `not_equals`, `in`, `not_in`, `regex`, `not_regex`, `empty`, `not_empty`, `min`, `max`, `contains_all`, `contains_none`, `subset_of`, `empty_list`, plus `if_empty` et `case_sensitive`. `${param}` lit un paramètre de l'actif ; s'il manque, le résultat est « non vérifiable » (jamais « conforme » par défaut).

## Ajouter un check
Dans `packages/connectors/uniaudit_connectors/`, décorer une fonction avec `@check("ssh", "nom", targets=("linux",))`. Elle renvoie une `Observation(valeur, méthode, preuve)` ou lève `NotVerifiable` / `NotApplicable`. Les commandes SSH passent par `check_command` (liste blanche, pas de redirection ni de substitution, `apt-get` en simulation uniquement) ; les noms fournis par l'utilisateur sont validés puis échappés.

## Valider
`uniaudit-engine --library library validate`, ou **Contrôles → Valider une fiche YAML** dans l'interface. Puis ajouter un cas conforme et un cas non conforme dans `tests/unit/test_controls_mvp.py`.
