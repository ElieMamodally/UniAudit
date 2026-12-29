import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, ChevronDown, Eye, FileCheck2, Fingerprint, Globe, KeyRound, LogIn, Server, ShieldCheck, Users } from "lucide-react";
import { Eyebrow, Logo, Mark } from "@/components/Brand";
import { cn } from "@/lib/utils";

const NAV = [["#a-propos", "À propos"], ["#controles", "Contrôles"], ["#rapports", "Rapports"], ["#methode", "Méthode"]];

const Pill = ({ to, dark, children }: { to: string; dark?: boolean; children: ReactNode }) => {
  const cls = cn("inline-flex shrink-0 items-center gap-3 whitespace-nowrap rounded-full px-6 py-3 text-sm font-semibold transition-colors",
    dark ? "bg-navy-900 text-white hover:bg-navy-700" : "bg-white text-slate-900 hover:bg-brand-100");
  const body = <>{children}<ArrowRight className="h-4 w-4" /></>;
  return to.startsWith("#") ? <a href={to} className={cls}>{body}</a> : <Link to={to} className={cls}>{body}</Link>;
};

const Panel = ({ id, className, children }: { id?: string; className?: string; children: ReactNode }) => (
  <section id={id} className={cn("scroll-mt-4 rounded-[1.75rem] bg-slate-50 p-6 shadow-[0_8px_30px_rgb(0_0_0/0.06)] sm:p-10", className)}>{children}</section>
);

const Heading = ({ children, className }: { children: ReactNode; className?: string }) => (
  <h2 className={cn("mt-4 text-3xl font-bold leading-[1.05] sm:text-4xl", className)}>{children}</h2>
);

/** Aperçu de l'interface dans un ordinateur portable (données d'exemple). */
function Laptop() {
  const rows = [["HTTPS et certificat", "Conforme", "bg-emerald-400/15 text-emerald-300"], ["En-têtes de sécurité", "À corriger", "bg-amber-400/15 text-amber-300"], ["Accès SSH", "Conforme", "bg-emerald-400/15 text-emerald-300"]];
  return (
    <div role="img" aria-label="Aperçu du tableau de bord UniAudit avec des données d'exemple" className="mx-auto w-full max-w-md paysage:w-64">
      <div className="rounded-t-2xl border-[6px] border-b-0 border-[#2c2c30] bg-navy-950 p-3 shadow-2xl sm:p-5 paysage:p-3">
        <div className="hidden items-center justify-between text-white sm:flex paysage:hidden">
          <Mark className="h-4 w-4" /><span className="text-[10px] text-slate-400">Exemple</span>
        </div>
        <div className="flex items-end justify-between gap-3 sm:mt-4 paysage:mt-0">
          <div><div className="whitespace-nowrap text-[11px] text-slate-400">Score global<span className="sm:hidden paysage:inline"> · exemple</span></div><div className="text-gradient text-4xl font-bold tracking-tighter sm:text-5xl paysage:text-4xl">86</div></div>
          <svg viewBox="0 0 120 44" className="h-11 w-28 sm:h-14 sm:w-36 paysage:h-9 paysage:w-24" fill="none">
            <path d="M2 38 L22 32 L42 34 L62 22 L82 18 L118 6 V44 H2z" fill="#7a5cfa" opacity=".22" />
            <path d="M2 38 L22 32 L42 34 L62 22 L82 18 L118 6" stroke="#9a8cff" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </div>
        <div className="mt-2.5 space-y-1.5 sm:mt-4 paysage:mt-2">
          {rows.map(([n, s, c], i) => (
            <div key={n} className={cn("items-center justify-between rounded-lg bg-white/5 px-3 py-1.5 text-[11px] text-slate-200 sm:py-2", ["flex", "hidden h-grand:flex lg:flex paysage:flex", "hidden h-tres-grand:flex lg:flex"][i])}>{n}<span className={cn("shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 font-medium", c)}>{s}</span></div>
          ))}
        </div>
      </div>
      <div className="relative -mx-3 h-2.5 sm:-mx-5 sm:h-3.5 rounded-b-2xl bg-gradient-to-b from-[#8d8987] to-[#3a3838]"><div className="mx-auto h-1 w-20 rounded-b-md sm:h-1.5 bg-[#2c2c30]" /></div>
    </div>
  );
}

const Code = ({ lines }: { lines: [string, string][] }) => (
  <div className="space-y-1.5 font-mono text-[11px] leading-4">
    {lines.map(([a, b]) => <div key={a} className="flex justify-between gap-2"><span className="truncate text-slate-300">{a}</span><span className="shrink-0 text-brand-300">{b}</span></div>)}
  </div>
);

const CHECKS = [
  { icon: Server, title: "Serveurs Linux", text: "18 contrôles par SSH, en lecture seule.", scene: "bg-scene", visual: <Code lines={[["PermitRootLogin", "no"], ["ports ouverts", "22, 443"], ["mises à jour", "0 en attente"], ["sauvegarde", "récente"]]} /> },
  { icon: Globe, title: "Sites web", text: "16 contrôles : TLS, en-têtes, cookies, RGPD.", scene: "bg-night", visual: <Code lines={[["TLS", "1.2 / 1.3"], ["HSTS", "actif"], ["cookies", "Secure"], ["/.git", "bloqué"]]} /> },
  { icon: KeyRound, title: "Authentification", text: "12 contrôles sur la connexion et les sessions.", scene: "bg-scene", visual: (
    <div className="flex h-full items-center justify-center gap-1.5">{[0, 1, 2, 3, 4, 5].map((i) => <span key={i} className="flex h-9 w-6 items-center justify-center rounded-md bg-white/10 ring-1 ring-white/20"><span className="h-1.5 w-1.5 rounded-full bg-brand-300" /></span>)}</div>) },
  { icon: Fingerprint, title: "Preuves", text: "Horodatées et scellées par empreinte SHA-256.", scene: "bg-night", visual: <p className="break-all font-mono text-[11px] leading-5 text-brand-300/90">9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</p> },
];

const REPORTS = [
  { title: "Direction", text: "Score, risques majeurs et tendance", cls: "bg-navy-900 md:-rotate-6 md:translate-y-3" },
  { title: "Technique", text: "Plan de correction priorisé", cls: "bg-gradient-to-b from-brand-400 to-brand-600 md:z-10" },
  { title: "Audit", text: "Résultats, preuves et limites", cls: "bg-[#2a1a5e] md:rotate-6 md:translate-y-3" },
];

const STEPS = [
  { title: "Déclarez vos actifs", text: "Ajoutez vos sites et serveurs, puis prouvez qu'ils vous appartiennent." },
  { title: "Lancez les contrôles", text: "À la demande ou selon un calendrier, avec un profil PME ou e-commerce." },
  { title: "Corrigez et prouvez", text: "Suivez chaque écart, contre-vérifiez, puis exportez vos rapports." },
];

export default function Landing() {
  return (
    <div className="bg-ambient min-h-full px-3 py-3 sm:px-6 sm:py-5">
      <div className="mx-auto max-w-6xl space-y-3">
        {/* Premier écran : occupe exactement la hauteur visible (100svh moins les marges de la page) */}
        <div className="bg-scene relative flex min-h-[calc(100svh-1.5rem)] flex-col overflow-hidden rounded-[1.75rem] text-white shadow-xl sm:min-h-[calc(100svh-2.5rem)]">
          <header className="flex items-center justify-between gap-2 bg-white/10 px-4 py-2.5 backdrop-blur-md sm:gap-4 sm:px-7 sm:py-3 paysage:py-1.5">
            <Logo />
            <nav aria-label="Sections" className="hidden rounded-full bg-white/10 p-1 text-sm md:flex">
              {NAV.map(([href, label]) => <a key={href} href={href} className="rounded-full px-4 py-2 text-white/90 transition-colors hover:bg-navy-950 hover:text-white">{label}</a>)}
            </nav>
            <Link to="/connexion" className="inline-flex items-center gap-2 rounded-full bg-white px-3.5 py-3 text-sm font-semibold leading-5 text-slate-900 hover:bg-brand-100 sm:px-4 sm:py-2.5"><LogIn className="hidden h-4 w-4 min-[340px]:block" />Connexion</Link>
          </header>

          <main className="grid flex-1 content-evenly items-center gap-4 px-5 py-4 sm:gap-6 sm:px-10 sm:py-5 paysage:grid-cols-[1fr_auto] paysage:content-center paysage:gap-5 paysage:px-6 paysage:py-2 md:paysage:grid-cols-[1fr_auto_auto] lg:grid-cols-[1.05fr_1fr_auto] lg:content-center lg:gap-8">
            <div>
              <div className="paysage:hidden"><Eyebrow dark>Audit de sécurité continu</Eyebrow></div>
              <h1 className="mt-[clamp(0.5rem,2svh,1.25rem)] text-[clamp(2rem,min(13vw,10svh),4.5rem)] paysage:mt-0 paysage:text-[clamp(1.75rem,11svh,2.75rem)] font-bold leading-[0.98] lg:text-[clamp(2.5rem,min(5.6vw,11svh),5rem)]">La sécurité, <span className="text-gradient block pb-2">prouvée.</span></h1>
              <p className="mt-[clamp(0.5rem,2svh,1rem)] max-w-md text-[0.9375rem] leading-6 text-white/85 sm:text-base sm:leading-7 paysage:text-sm paysage:leading-5">UniAudit contrôle vos serveurs et vos sites, conserve les preuves et vous guide jusqu'à la correction.</p>
              <div className="mt-[clamp(0.75rem,2.5svh,2rem)] flex items-center gap-2 sm:gap-3">
                <Pill to="/connexion">Accéder<span className="-ml-2 hidden min-[340px]:inline">à la plateforme</span></Pill>
                <a href="#a-propos" className="group inline-flex items-center gap-3 text-sm font-medium sm:px-2"><span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full ring-1 ring-white/40 group-hover:bg-white/10"><ChevronDown className="h-4 w-4" /></span><span className="sr-only sm:max-lg:not-sr-only min-[1180px]:not-sr-only paysage:sr-only">Découvrir</span></a>
              </div>
            </div>
            <div className="hidden px-3 sm:px-5 h-moyen:block lg:block paysage:hidden md:paysage:block"><Laptop /></div>
            <dl className="grid grid-cols-3 gap-3 rounded-2xl bg-white/10 px-4 py-3 ring-1 paysage:grid-cols-1 paysage:gap-1.5 paysage:px-4 paysage:py-3 sm:p-5 ring-white/20 backdrop-blur-md lg:w-36 lg:grid-cols-1 lg:gap-0 lg:divide-y lg:divide-white/15">
              {[["46", "contrôles"], ["7", "référentiels"], ["4", "types de rapports"]].map(([n, l]) => <div key={l} className="flex flex-col-reverse justify-end lg:py-[clamp(0.5rem,2svh,1rem)]"><dt className="text-xs leading-4 text-white/80">{l.startsWith("types de ") ? <><span className="hidden min-[480px]:inline">types de </span>rapports</> : l}</dt><dd className="text-2xl font-bold tracking-tight sm:text-3xl paysage:text-xl">{n}</dd></div>)}
            </dl>
          </main>
        </div>

        <Panel id="a-propos" className="grid items-center gap-8 lg:grid-cols-[1fr_1fr_0.9fr]">
          <div>
            <Eyebrow>À propos</Eyebrow>
            <Heading>Du constat à la correction</Heading>
            <p className="mt-4 text-sm leading-6 text-slate-600">Conçu pour les PME et les sites e-commerce : chaque contrôle produit un résultat clair, une preuve et une recommandation que votre équipe peut appliquer.</p>
            <div className="mt-6"><Pill to="#methode" dark>Voir la méthode</Pill></div>
          </div>
          <div className="bg-night flex min-h-56 flex-col justify-center rounded-3xl p-6 text-white" role="img" aria-label="Cycle de vie d'un écart : ouvert, à vérifier, clos">
            {[["Ouvert", "En-tête CSP absent", "bg-red-400"], ["À vérifier", "Premier résultat conforme", "bg-amber-300"], ["Clos", "Deux résultats conformes", "bg-emerald-400"]].map(([s, t, c], i) => (
              <div key={s} className="flex gap-4"><div className="flex flex-col items-center"><span className={cn("mt-1.5 h-3 w-3 rounded-full", c)} />{i < 2 && <span className="w-px flex-1 bg-white/25" />}</div><div className="pb-5"><div className="font-semibold">{s}</div><div className="text-xs text-white/75">{t}</div></div></div>
            ))}
          </div>
          <ul className="space-y-5">
            {([[Eye, "Lecture seule", "sur vos cibles"], [ShieldCheck, "Propriété vérifiée", "avant tout audit"], [Users, "Données isolées", "par organisation"]] as const).map(([I, a, b]) => (
              <li key={a} className="flex items-center gap-4"><span className="flex h-14 w-14 shrink-0 items-center justify-center rounded-full bg-slate-200/70"><I className="h-5 w-5" /></span><span className="text-sm font-medium leading-5">{a}<br />{b}</span></li>
            ))}
          </ul>
        </Panel>

        <Panel id="controles">
          <Eyebrow>Contrôles</Eyebrow>
          <Heading>Ce que nous vérifions</Heading>
          <div className="mt-7 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {CHECKS.map((c) => (
              <article key={c.title} className="overflow-hidden rounded-3xl bg-slate-200/60">
                <div className={cn("h-36 p-5", c.scene)} aria-hidden="true">{c.visual}</div>
                <div className="relative px-5 pb-6 pt-9">
                  <span className="absolute -top-6 left-4 flex h-12 w-12 items-center justify-center rounded-full bg-slate-50 shadow-md"><c.icon className="h-5 w-5" /></span>
                  <h3 className="font-semibold">{c.title}</h3><p className="mt-1.5 text-sm leading-5 text-slate-600">{c.text}</p>
                </div>
              </article>
            ))}
          </div>
        </Panel>

        <section id="rapports" className="bg-night grid scroll-mt-4 items-center gap-10 overflow-hidden rounded-[1.75rem] p-6 text-white shadow-xl sm:p-10 lg:grid-cols-[1fr_1.5fr]">
          <div>
            <Eyebrow dark>Rapports</Eyebrow>
            <Heading>Un rapport pour chaque lecteur</Heading>
            <p className="mt-4 max-w-sm text-sm leading-6 text-white/85">Des PDF prêts à partager, dont l'authenticité se vérifie par empreinte. Un dossier dédié existe aussi pour l'auditeur externe.</p>
            <div className="mt-6"><Pill to="/connexion">Générer un rapport</Pill></div>
          </div>
          <div className="grid gap-3 sm:grid-cols-3 md:gap-0 md:px-6">
            {REPORTS.map((r) => (
              <div key={r.title} className={cn("flex min-h-44 flex-col justify-between rounded-3xl p-5 shadow-2xl ring-1 ring-white/25 md:min-h-60", r.cls)}>
                <FileCheck2 className="h-7 w-7" /><div><div className="text-xl font-bold tracking-tight">{r.title}</div><p className="mt-1 text-xs leading-4 text-white/90">{r.text}</p></div>
              </div>
            ))}
          </div>
        </section>

        <Panel className="grid items-center gap-6 lg:grid-cols-[1fr_1.7fr]">
          <div><Eyebrow>Transparence</Eyebrow><Heading>Ce que le score ne dit pas</Heading></div>
          <p className="rounded-3xl bg-white p-6 text-sm leading-6 text-slate-600 shadow-sm">UniAudit couvre les contrôles techniques automatisables. Il ne remplace ni un test d'intrusion, ni un audit de gouvernance, et ne vaut pas certification. Les contrôles non vérifiables sont exclus du score : lisez-le toujours avec son taux de couverture.</p>
        </Panel>

        <Panel id="methode" className="grid gap-8 lg:grid-cols-[1fr_2.4fr]">
          <div><Eyebrow>Méthode</Eyebrow><Heading>Trois étapes, un suivi continu</Heading></div>
          <ol className="grid gap-4 sm:grid-cols-3">
            {STEPS.map((s, i) => (
              <li key={s.title} className="rounded-3xl bg-white p-5 shadow-sm"><span className="text-4xl font-bold tracking-tighter text-brand-500">{i + 1}</span><h3 className="mt-4 font-semibold">{s.title}</h3><p className="mt-1.5 text-sm leading-5 text-slate-600">{s.text}</p></li>
            ))}
          </ol>
        </Panel>

        <footer className="rounded-[1.75rem] bg-navy-900 p-6 text-white sm:p-10">
          <div className="flex flex-col justify-between gap-8 sm:flex-row">
            <Logo subtitle="Contrôler · Prouver · Corriger" />
            <nav aria-label="Pied de page" className="grid grid-cols-2 gap-x-12 gap-y-2 text-sm text-white/80">
              {NAV.map(([href, label]) => <a key={href} href={href} className="hover:text-white">{label}</a>)}
              <Link to="/connexion" className="hover:text-white">Connexion</Link>
            </nav>
          </div>
          <p className="mt-8 border-t border-white/10 pt-5 text-center text-xs text-white/60">© {new Date().getFullYear()} UniAudit</p>
        </footer>
      </div>
    </div>
  );
}
