"""Crée infra/lab/.env avec des secrets aléatoires propres au laboratoire (jamais commité)."""
import base64
import secrets
from pathlib import Path

path = Path(__file__).with_name(".env")
if path.exists():
    print("infra/lab/.env existe déjà : inchangé")
else:
    path.write_text("\n".join([
        "UNIAUDIT_ENV_FILE=infra/lab/.env",
        "UNIAUDIT_ENV=dev",
        f"POSTGRES_PASSWORD={secrets.token_hex(16)}",
        f"UNIAUDIT_APP_DB_PASSWORD={secrets.token_hex(16)}",
        f"UNIAUDIT_SESSION_SECRET={secrets.token_hex(32)}",
        f"UNIAUDIT_SECRETS_KEY={base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}",
        f"UNIAUDIT_IP_PSEUDONYMIZATION_SALT={secrets.token_hex(16)}",
        "UNIAUDIT_PUBLIC_URL=http://localhost:8080",
        "UNIAUDIT_FRONTEND_ORIGIN=http://localhost:8080",
        "UNIAUDIT_COOKIE_SECURE=false",
        "UNIAUDIT_HTTP_PORT=127.0.0.1:8080",
    ]) + "\n", encoding="utf-8", newline="\n")
    print("infra/lab/.env créé")
