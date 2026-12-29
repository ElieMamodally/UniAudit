import { Link } from "react-router-dom";
import {
  ArrowRight,
  ShieldCheck,
  Radar,
  FileCheck2,
  Lock,
  Server,
  Globe,
  Clock3,
  CheckCircle2,
  LineChart,
} from "lucide-react";

const features = [
  {
    icon: Radar,
    title: "Audits continus",
    text: "Planifiez des contrôles automatiques sur vos serveurs Linux et applications web, sans agents intrusifs.",
  },
  {
    icon: FileCheck2,
    title: "Preuves horodatées",
    text: "Chaque résultat conserve une preuve vérifiable, avec empreinte SHA-256 et historique des exécutions.",
  },
  {
    icon: LineChart,
    title: "Pilotage clair",
    text: "Suivez un score, la couverture des contrôles, les écarts prioritaires et l'évolution dans le temps.",
  },
  {
    icon: Lock,
    title: "Sécurité by design",
    text: "Accès lecture seule, MFA, isolation multi-organisation, secrets chiffrés et journal d'audit.",
  },
];

const steps = [
  { n: "01", title: "Déclarez vos actifs", text: "Ajoutez vos services, domaines et serveurs, puis validez la propriété." },
  { n: "02", title: "Lancez les contrôles", text: "UniAudit exécute les contrôles techniques adaptés au profil PME ou e-commerce." },
  { n: "03", title: "Corrigez et prouvez", text: "Suivez les écarts, relancez un audit et exportez des rapports prêts à partager." },
];

const checks = [
  "46 contrôles versionnés (serveur, web, authentification)",
  "Rapports PDF pour direction, technique et audit",
  "Isolation des données par organisation (RLS PostgreSQL)",
  "Aucune commande destructive sur vos cibles",
];

export default function Landing() {
  return (
    <div className="min-h-full bg-slate-950 text-white">
      <header className="border-b border-white/10 bg-slate-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-brand-500/15 ring-1 ring-brand-400/30">
              <ShieldCheck className="h-5 w-5 text-brand-400" />
            </div>
            <div>
              <div className="text-lg font-semibold tracking-tight">UniAudit</div>
              <div className="text-xs text-slate-400">Audit de sécurité continu</div>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <a href="#fonctionnalites" className="hidden text-sm text-slate-300 hover:text-white sm:block">Fonctionnalités</a>
            <a href="#securite" className="hidden text-sm text-slate-300 hover:text-white sm:block">Sécurité</a>
            <Link to="/connexion" className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-brand-400">
              Se connecter <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        </div>
      </header>

      <main>
        <section className="relative overflow-hidden">
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(20,184,166,0.18),_transparent_55%),radial-gradient(ellipse_at_bottom_right,_rgba(56,189,248,0.12),_transparent_45%)]" />
          <div className="mx-auto grid max-w-7xl gap-12 px-6 py-20 lg:grid-cols-2 lg:items-center lg:py-28">
            <div className="relative">
              <div className="inline-flex items-center gap-2 rounded-full border border-brand-400/20 bg-brand-400/10 px-3 py-1 text-xs font-medium text-brand-300">
                <span className="h-1.5 w-1.5 rounded-full bg-brand-400" />
                Plateforme d'audit pour PME & e-commerce
              </div>
              <h1 className="mt-6 text-4xl font-semibold leading-tight tracking-tight sm:text-5xl">
                Votre sécurité,
                <span className="text-brand-400"> vérifiée en continu.</span>
              </h1>
              <p className="mt-5 max-w-xl text-base leading-7 text-slate-300">
                UniAudit contrôle automatiquement vos serveurs Linux et applications web, conserve des preuves horodatées
                et transforme les constats techniques en actions claires pour vos équipes.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-4">
                <Link to="/connexion" className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-5 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-brand-500/20 hover:bg-brand-400">
                  Accéder à la plateforme <ArrowRight className="h-4 w-4" />
                </Link>
                <a href="#fonctionnalites" className="inline-flex items-center gap-2 rounded-md border border-white/15 px-5 py-3 text-sm font-medium text-white hover:bg-white/5">
                  Découvrir
                </a>
              </div>
              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm text-slate-400">
                <span className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-brand-400" />Lecture seule</span>
                <span className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-brand-400" />Preuves infalsifiables</span>
                <span className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-brand-400" />Multi-organisation</span>
              </div>
            </div>

            <div className="relative">
              <div className="rounded-2xl border border-white/10 bg-white/[0.04] p-5 shadow-2xl backdrop-blur">
                <div className="flex items-center justify-between border-b border-white/10 pb-4">
                  <div>
                    <div className="text-sm font-medium text-white">Vue d'ensemble</div>
                    <div className="text-xs text-slate-400">Dernier audit : aujourd'hui, 09:24</div>
                  </div>
                  <div className="rounded-full bg-emerald-400/10 px-3 py-1 text-xs font-medium text-emerald-300 ring-1 ring-emerald-400/20">Score 86 / 100</div>
                </div>
                <div className="mt-5 grid grid-cols-3 gap-3">
                  {[
                    { label: "Actifs suivis", value: "12", icon: Server },
                    { label: "Contrôles vérifiés", value: "34/34", icon: FileCheck2 },
                    { label: "Prochain audit", value: "Planifié", icon: Clock3 },
                  ].map((s) => (
                    <div key={s.label} className="rounded-xl bg-white/[0.04] p-4 ring-1 ring-white/5">
                      <s.icon className="h-4 w-4 text-brand-400" />
                      <div className="mt-3 text-lg font-semibold text-white">{s.value}</div>
                      <div className="mt-1 text-[11px] leading-4 text-slate-400">{s.label}</div>
                    </div>
                  ))}
                </div>
                <div className="mt-4 space-y-3">
                  {[
                    { name: "HTTPS & certificat", status: "Conforme", tone: "text-emerald-300 bg-emerald-400/10" },
                    { name: "En-têtes de sécurité", status: "À corriger", tone: "text-amber-300 bg-amber-400/10" },
                    { name: "Exposition SSH", status: "Conforme", tone: "text-emerald-300 bg-emerald-400/10" },
                  ].map((r) => (
                    <div key={r.name} className="flex items-center justify-between rounded-lg bg-slate-900/60 px-4 py-3 ring-1 ring-white/5">
                      <div className="flex items-center gap-3">
                        <Globe className="h-4 w-4 text-slate-400" />
                        <span className="text-sm text-slate-200">{r.name}</span>
                      </div>
                      <span className={`rounded-full px-2.5 py-1 text-[11px] font-medium ${r.tone}`}>{r.status}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div className="pointer-events-none absolute -right-6 -top-6 h-28 w-28 rounded-full bg-brand-400/20 blur-3xl" />
            </div>
          </div>
        </section>

        <section id="fonctionnalites" className="border-t border-white/10 bg-slate-900/40">
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="max-w-2xl">
              <p className="text-sm font-medium text-brand-400">Fonctionnalités</p>
              <h2 className="mt-2 text-3xl font-semibold tracking-tight">Tout ce qu'il faut pour auditer, suivre et prouver.</h2>
              <p className="mt-4 text-slate-300">Conçu pour les équipes qui veulent une vision fiable de leur posture de sécurité, sans outillage lourd.</p>
            </div>
            <div className="mt-12 grid gap-6 md:grid-cols-2 xl:grid-cols-4">
              {features.map((f) => (
                <div key={f.title} className="rounded-2xl border border-white/10 bg-white/[0.03] p-6">
                  <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-brand-500/10 ring-1 ring-brand-400/20">
                    <f.icon className="h-5 w-5 text-brand-400" />
                  </div>
                  <h3 className="mt-5 text-base font-semibold text-white">{f.title}</h3>
                  <p className="mt-2 text-sm leading-6 text-slate-400">{f.text}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="border-t border-white/10">
          <div className="mx-auto grid max-w-7xl gap-12 px-6 py-20 lg:grid-cols-2">
            <div>
              <p className="text-sm font-medium text-brand-400">Comment ça marche</p>
              <h2 className="mt-2 text-3xl font-semibold tracking-tight">Un flux simple, du contrôle à la correction.</h2>
              <div className="mt-10 space-y-6">
                {steps.map((s) => (
                  <div key={s.n} className="flex gap-4">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-brand-500/10 text-sm font-semibold text-brand-300 ring-1 ring-brand-400/20">{s.n}</div>
                    <div>
                      <h3 className="font-medium text-white">{s.title}</h3>
                      <p className="mt-1 text-sm leading-6 text-slate-400">{s.text}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div id="securite" className="rounded-2xl border border-white/10 bg-gradient-to-b from-white/[0.05] to-transparent p-8">
              <div className="flex items-center gap-3">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/10 ring-1 ring-emerald-400/20">
                  <Lock className="h-5 w-5 text-emerald-300" />
                </div>
                <div>
                  <h3 className="text-lg font-semibold text-white">Sécurité intégrée</h3>
                  <p className="text-sm text-slate-400">Pensé pour auditer sans créer de risque.</p>
                </div>
              </div>
              <ul className="mt-8 space-y-4">
                {checks.map((c) => (
                  <li key={c} className="flex items-start gap-3 text-sm text-slate-300">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-brand-400" />
                    <span>{c}</span>
                  </li>
                ))}
              </ul>
              <div className="mt-8 rounded-xl border border-amber-400/20 bg-amber-400/5 p-4 text-sm text-amber-100/90">
                UniAudit couvre les contrôles techniques automatisables. Il ne remplace pas un test d'intrusion ni un audit de gouvernance.
              </div>
            </div>
          </div>
        </section>

        <section className="border-t border-white/10">
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="rounded-2xl border border-brand-400/20 bg-brand-500/10 px-8 py-10 text-center">
              <h2 className="text-2xl font-semibold tracking-tight text-white">Prêt à reprendre la main sur votre sécurité ?</h2>
              <p className="mx-auto mt-3 max-w-2xl text-sm leading-6 text-slate-300">
                Connectez-vous à votre espace UniAudit pour lancer un audit, suivre vos écarts et générer vos rapports.
              </p>
              <Link to="/connexion" className="mt-6 inline-flex items-center gap-2 rounded-md bg-white px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-slate-100">
                Se connecter <ArrowRight className="h-4 w-4" />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-white/10">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-6 py-8 sm:flex-row sm:items-center">
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <ShieldCheck className="h-4 w-4 text-brand-400" />
            <span>UniAudit</span>
            <span className="text-slate-600">·</span>
            <span>Plateforme d'audit de sécurité continu</span>
          </div>
          <div className="text-xs text-slate-500">© {new Date().getFullYear()} UniAudit. Tous droits réservés.</div>
        </div>
      </footer>
    </div>
  );
}
