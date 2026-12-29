import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { api } from "@/lib/api";
import { Button, ErrorBox, Field, Input } from "@/components/ui";
import { Shell } from "./Login";

const POLICY = "12 caractères minimum, sans reprendre votre adresse e-mail ; une phrase de passe est idéale.";

/** Jeton lu dans le fragment (#token=…) : le navigateur ne le transmet jamais au serveur. */
function useLinkToken() {
  const { hash, search } = useLocation();
  return new URLSearchParams(hash.slice(1)).get("token") ?? new URLSearchParams(search).get("token");
}

export function AcceptInvitation() {
  const token = useLinkToken();
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try { await api("/auth/invitations/accept", { body: { token: token, full_name: fullName, password: password || undefined } }); setDone(true); }
    catch (err) { setError(err); } finally { setBusy(false); }
  }
  return (
    <Shell subtitle="Rejoindre une organisation">
      {done ? <p className="text-sm text-slate-600">Invitation acceptée. <Link className="text-brand-700 underline" to="/connexion">Se connecter</Link></p> : (
        <form onSubmit={submit} className="space-y-4">
          <Field label="Nom complet"><Input value={fullName} onChange={(e) => setFullName(e.target.value)} /></Field>
          <Field label="Mot de passe" hint={`${POLICY} Laissez vide si vous avez déjà un compte.`}><Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
          <ErrorBox error={error} />
          <Button className="w-full" loading={busy}>Accepter l'invitation</Button>
        </form>
      )}
    </Shell>
  );
}

export function ResetPassword() {
  const token = useLinkToken();
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try { await api("/auth/password-reset/confirm", { body: { token: token, new_password: password } }); setDone(true); }
    catch (err) { setError(err); } finally { setBusy(false); }
  }
  return (
    <Shell subtitle="Nouveau mot de passe">
      {done ? <p className="text-sm text-slate-600">Mot de passe modifié ; toutes vos sessions ont été fermées. <Link className="text-brand-700 underline" to="/connexion">Se connecter</Link></p> : (
        <form onSubmit={submit} className="space-y-4">
          <Field label="Nouveau mot de passe" hint={POLICY}><Input type="password" required autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
          <ErrorBox error={error} />
          <Button className="w-full" loading={busy}>Enregistrer</Button>
        </form>
      )}
    </Shell>
  );
}
