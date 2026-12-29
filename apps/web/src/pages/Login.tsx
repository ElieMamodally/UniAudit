import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { ShieldCheck, ArrowLeft } from "lucide-react";
import { Link } from "react-router-dom";
import { api, ApiError } from "@/lib/api";
import { useAuth, type Me } from "@/lib/auth";
import { Button, ErrorBox, Field, Input } from "@/components/ui";

function Shell({ children, subtitle, backTo }: { children: React.ReactNode; subtitle: string; backTo?: string }) {
  return (
    <div className="flex min-h-full items-center justify-center bg-navy-900 px-4 py-12">
      <div className="w-full max-w-sm">
        {backTo && (
          <Link to={backTo} className="mb-6 inline-flex items-center gap-2 text-sm text-slate-400 hover:text-white">
            <ArrowLeft className="h-4 w-4" /> Retour
          </Link>
        )}
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-brand-500/10 ring-1 ring-brand-400/20">
            <ShieldCheck className="h-8 w-8 text-brand-400" />
          </div>
          <h1 className="mt-4 text-2xl font-semibold text-white">UniAudit</h1>
          <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
        </div>
        <div className="rounded-xl border border-white/10 bg-white p-6 shadow-2xl">{children}</div>
        <p className="mt-6 text-center text-xs text-slate-500">Accès réservé aux utilisateurs autorisés.</p>
      </div>
    </div>
  );
}

export default function Login() {
  const { setMe } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [forgot, setForgot] = useState(false);
  const [sent, setSent] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setMe(await api<Me>("/auth/login", { body: { email, password, otp: otp || undefined } }));
    } catch (err) {
      if (err instanceof ApiError && err.code === "mfa_required") setNeedOtp(true);
      else setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function reset(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try { await api("/auth/password-reset/request", { body: { email } }); setSent(true); }
    catch (err) { setError(err); } finally { setBusy(false); }
  }

  if (forgot)
    return (
      <Shell subtitle="Réinitialisation du mot de passe" backTo="/">
        {sent ? <p className="text-sm text-slate-600">Si un compte correspond à cette adresse, un lien valable 30 minutes vient d'être envoyé.</p> : (
          <form onSubmit={reset} className="space-y-4">
            <Field label="Adresse e-mail"><Input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
            <ErrorBox error={error} />
            <Button className="w-full" loading={busy}>Envoyer le lien</Button>
          </form>
        )}
        <button className="mt-4 text-xs text-brand-700 hover:underline" onClick={() => { setForgot(false); setSent(false); }}>Retour à la connexion</button>
      </Shell>
    );

  return (
    <Shell subtitle="Connectez-vous à votre espace" backTo="/">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Adresse e-mail"><Input type="email" required autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
        <Field label="Mot de passe"><Input type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
        {needOtp && (
          <Field label="Code de double authentification" hint="Code à 6 chiffres de votre application d'authentification.">
            <Input inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={8} value={otp} onChange={(e) => setOtp(e.target.value)} />
          </Field>
        )}
        <ErrorBox error={error} />
        <Button className="w-full" loading={busy}>Se connecter</Button>
      </form>
      <button className="mt-4 text-xs text-brand-700 hover:underline" onClick={() => setForgot(true)}>Mot de passe oublié ?</button>
    </Shell>
  );
}

export function MfaSetup() {
  const { setMe, logout } = useAuth();
  const [secret, setSecret] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [qr, setQr] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("/auth/mfa/setup", { method: "POST" }).then(async (s) => { setSecret(s); setQr(await QRCode.toDataURL(s.otpauth_uri, { margin: 1, width: 200 })); }).catch(setError);
  }, []);

  async function verify(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try { setMe(await api<Me>("/auth/mfa/verify", { body: { code } })); } catch (err) { setError(err); } finally { setBusy(false); }
  }

  return (
    <Shell subtitle="Double authentification obligatoire pour votre rôle">
      <p className="text-sm text-slate-600">Scannez ce QR code avec une application d'authentification (FreeOTP, Aegis, Google Authenticator), puis saisissez le code affiché.</p>
      {qr && <img src={qr} alt="QR code de configuration TOTP" className="mx-auto my-4 h-48 w-48" />}
      {secret && <p className="mb-4 break-all rounded bg-slate-50 p-2 text-center font-mono text-xs text-slate-600">{secret.secret}</p>}
      <form onSubmit={verify} className="space-y-4">
        <Field label="Code à 6 chiffres"><Input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
        <ErrorBox error={error} />
        <Button className="w-full" loading={busy}>Activer</Button>
      </form>
      <button className="mt-4 text-xs text-slate-500 hover:underline" onClick={logout}>Se déconnecter</button>
    </Shell>
  );
}

export { Shell };
