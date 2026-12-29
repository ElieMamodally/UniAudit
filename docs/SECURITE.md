# Sécurité de la plateforme

## Envers les cibles
- **Lecture seule** : commandes SSH figées dans le code, liste blanche, aucune écriture ; `apt-get` en simulation ; compte `root` refusé pour l'accès SSH.
- **Autorisation** : propriété validée par DNS TXT ou fichier HTTP (jeton aléatoire haché, valable 72 h, validation de 365 jours), vérifiée par l'API **et** par le worker juste avant l'exécution ; changer l'adresse annule la validation.
- **SSRF** : résolution DNS à chaque connexion et à chaque redirection ; refus de localhost, des réseaux privés, link-local, réservés et des métadonnées cloud. Liste blanche de laboratoire explicite ; link-local et métadonnées toujours interdits.
- **DNS rebinding** : HTTP, TLS et SSH se connectent à l'adresse IP qui vient d'être validée, sans seconde résolution ; proxys d'environnement ignorés ; réponses HTTP limitées à 3 Mo.
- **Charge** : pause entre requêtes, plafond de requêtes par audit, 10 tentatives de connexion au maximum par exécution, aucun audit concurrent sur une même cible.
- **SSH** : empreinte d'hôte enregistrée au premier contact puis vérifiée strictement ; le mode « local » du CLI n'est jamais accessible depuis la plateforme.

## Plateforme
- **Suppression d'une organisation** : réservée à l'administrateur plateforme, uniquement si elle est suspendue et vide (ni membre, ni actif, service, audit, écart, preuve ou rapport), avec saisie du nom. Les invitations en attente sont annulées et la suppression reste journalisée.
- Mots de passe Argon2id, 12 caractères minimum, mots de passe courants refusés ; message d'erreur unique et temps de réponse homogène (pas d'énumération).
- Verrouillage du compte après 5 échecs de mot de passe ou de code TOTP (15 min) et limitation par IP des échecs. L'IP vient d'un en-tête réécrit par le proxy (`UNIAUDIT_CLIENT_IP_HEADER`), jamais d'un `X-Forwarded-For` fourni par le client.
- Calculs Argon2 simultanés bornés et corps de requête limité à 1 Mo (31 Mo pour vérifier un rapport) contre l'épuisement mémoire.
- Session : cookie `HttpOnly`, `Secure`, `SameSite=Strict`, jeton haché en base, 8 h ; CSRF en double soumission lié à la session ; révocation de toutes les sessions au changement ou à la réinitialisation du mot de passe (lien à usage unique, 30 min).
- MFA TOTP obligatoire pour les administrateurs et auditeurs ; session limitée à la configuration de la MFA tant qu'elle n'est pas activée, y compris pour un membre promu en cours de session. Un code TOTP ne sert qu'une fois.
- Liens d'invitation et de réinitialisation : jeton dans le fragment d'URL (`#token=`), absent des journaux du serveur ; en production, aucun contenu d'e-mail n'est journalisé.
- Exports : formules neutralisées dans le CSV, noms de fichiers assainis dans l'archive ; aucun fichier ni URL chargé par les rapports PDF.
- **Isolation** : filtre applicatif + Row Level Security PostgreSQL (FORCE) avec un rôle applicatif sans BYPASSRLS ; une organisation inconnue ou non autorisée renvoie 404.
- Secrets d'accès chiffrés (Fernet, clé hors base), jamais renvoyés par l'API ni écrits dans les journaux, les preuves ou les exports.
- Preuves et journal en ajout seul (REVOKE UPDATE/DELETE + trigger) ; purge uniquement via une fonction contrôlée, hors conservation légale.
- IP pseudonymisées (HMAC salé) dans le journal et les preuves de journaux.
- En-têtes : CSP stricte, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS en production ; documentation OpenAPI désactivée en production ; erreurs internes sans détail côté client.
