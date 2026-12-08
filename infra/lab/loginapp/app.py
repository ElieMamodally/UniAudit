"""Application de connexion VOLONTAIREMENT vulnérable (laboratoire UniAudit uniquement) :
messages d'erreur distincts, aucune limitation des tentatives, session non régénérée,
déconnexion sans invalidation, pas d'expiration. Compte de test : test@lab.local / LabTest-2026"""
import secrets

from flask import Flask, redirect, request, send_from_directory

app = Flask(__name__)
USERS = {"test@lab.local": "LabTest-2026"}
SESSIONS: dict[str, str] = {}
FORM = '<form method="post" action="/login"><input name="email"><input name="password" type="password"><button>OK</button></form>'


@app.get("/")
def home():
    return f"<h1>Espace client</h1><a href='/login'>Connexion</a>"


@app.route("/login", methods=["GET", "POST"])
def login():
    sid = request.cookies.get("session") or secrets.token_hex(8)
    if request.method == "GET":
        r = app.make_response(FORM)
        r.set_cookie("session", sid)
        return r
    email, pwd = request.form.get("email", ""), request.form.get("password", "")
    if email not in USERS:
        return FORM + "<p>Utilisateur inconnu</p>", 200
    if USERS[email] != pwd:
        return FORM + "<p>Mot de passe incorrect</p>", 200
    SESSIONS[sid] = email  # identifiant de session conservé (fixation)
    r = redirect("/compte")
    r.set_cookie("session", sid)
    return r


@app.get("/compte")
def account():
    if SESSIONS.get(request.cookies.get("session", "")):
        return "<p>Bienvenue, vous êtes connecté</p><a href='/logout'>Déconnexion</a>"
    return redirect("/login")


@app.get("/logout")
def logout():
    return redirect("/")  # la session reste valide côté serveur


@app.get("/.well-known/<path:name>")
def well_known(name):
    return send_from_directory("/app/well-known", name)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)  # noqa: S104 - laboratoire isolé
