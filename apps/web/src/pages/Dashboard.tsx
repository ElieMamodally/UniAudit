import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, ReferenceLine } from "recharts";
import { AlertOctagon, GitMerge, Server, Clock } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Card, CardBody, CardHeader, Empty, MapBadge, PageHeader, ScoreBadge, Spinner, Stat, ErrorBox, Badge } from "@/components/ui";
import { PRIORITY, RUN_STATUS, STATE, fmtDate, fmtDateTime, pct } from "@/lib/utils";

const TAGS: Record<string, string> = { internet_exposed: "Exposé Internet", payment: "Paiement", personal_data: "Données personnelles" };

export default function Dashboard() {
  const { org } = useAuth();
  const { data, isLoading, error } = useQuery({ queryKey: ["dashboard", org?.id], queryFn: () => api("/dashboard") });
  if (isLoading) return <Spinner />;
  if (error) return <ErrorBox error={error} />;
  const d = data;
  const prio = d.findings_by_priority ?? {};
  const sameDay = d.trend.length > 1 && fmtDate(d.trend[0].at) === fmtDate(d.trend[d.trend.length - 1].at);
  const trend = d.trend.map((t: any) => ({ date: sameDay ? new Date(t.at).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) : fmtDate(t.at), score: t.value === null ? null : Math.round(t.value) }));
  return (
    <>
      <PageHeader title="Tableau de bord" description={`${org?.name} · seuils : vert ≥ ${d.thresholds.green} %, orange ≥ ${d.thresholds.orange} %`} />
      <div className="grid gap-4 md:grid-cols-4">
        <Card className="p-5 md:col-span-1">
          <div className="text-xs font-medium uppercase tracking-wide text-slate-500">Score global</div>
          <div className="mt-2"><ScoreBadge value={d.score.value} band={d.band} size="lg" /></div>
          <div className="mt-2 text-xs text-slate-500">Couverture : {d.score.verified} / {d.score.applicable} contrôles vérifiés ({pct(d.score.coverage === null ? null : d.score.coverage * 100)})</div>
        </Card>
        <Stat label="Écarts ouverts" icon={<AlertOctagon className="h-4 w-4" />}
          value={Object.values(prio).reduce((a: number, b: any) => a + b, 0) as number}
          hint={<span className="flex flex-wrap gap-1">{["critical", "high", "medium", "low"].map((p) => prio[p] ? <Badge key={p} tone={PRIORITY[p].tone}>{PRIORITY[p].label} · {prio[p]}</Badge> : null)}</span>} />
        <Stat label="Risques corrélés actifs" icon={<GitMerge className="h-4 w-4" />} value={d.active_correlations} hint="Combinaisons d'écarts sur un même service" />
        <Stat label="Actifs" icon={<Server className="h-4 w-4" />} value={d.assets.total}
          hint={d.assets.unvalidated ? <span className="text-amber-700">{d.assets.unvalidated} sans propriété validée</span> : "Propriété validée pour tous"} />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Évolution du score" description="180 derniers jours" actions={d.last_run && <span className="flex items-center gap-1 text-xs text-slate-500"><Clock className="h-3.5 w-3.5" />Dernier audit {fmtDateTime(d.last_run.at)} <MapBadge map={RUN_STATUS} value={d.last_run.status} /></span>} />
          <CardBody>
            {trend.length < 2 ? <Empty title="Pas encore d'historique">Le graphique apparaît après deux audits.</Empty> : (
              <div className="h-64">
                <ResponsiveContainer>
                  <AreaChart data={trend} margin={{ left: -20, right: 8, top: 8 }}>
                    <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#7a5cfa" stopOpacity={0.25} /><stop offset="100%" stopColor="#7a5cfa" stopOpacity={0} /></linearGradient></defs>
                    <CartesianGrid stroke="#e2e2e5" vertical={false} />
                    <XAxis dataKey="date" tick={{ fontSize: 11, fill: "#6b6b74" }} tickLine={false} axisLine={false} minTickGap={24} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "#6b6b74" }} tickLine={false} axisLine={false} />
                    <ReferenceLine y={d.thresholds.green} stroke="#10b981" strokeDasharray="4 4" />
                    <ReferenceLine y={d.thresholds.orange} stroke="#f97316" strokeDasharray="4 4" />
                    <Tooltip formatter={(v: any) => [`${v} %`, "Score"]} />
                    <Area type="monotone" dataKey="score" stroke="#6540ea" strokeWidth={2} fill="url(#g)" connectNulls />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Écarts prioritaires" actions={<Link to="/ecarts" className="text-xs text-brand-700 hover:underline">Tout voir</Link>} />
          <div className="divide-y divide-slate-100">
            {d.top_findings.length === 0 && <Empty title="Aucun écart ouvert" />}
            {d.top_findings.map((f: any) => (
              <Link key={f.id} to={`/ecarts/${f.id}`} className="block px-5 py-3 hover:bg-slate-50">
                <div className="flex items-center justify-between gap-2"><span className="text-sm font-medium">{f.control}</span><MapBadge map={PRIORITY} value={f.priority} /></div>
                <div className="mt-0.5 truncate text-xs text-slate-600">{f.title}</div>
                <div className="mt-1 flex items-center gap-2 text-xs text-slate-500">{f.asset.name} · <MapBadge map={STATE} value={f.state} /></div>
              </Link>
            ))}
          </div>
        </Card>
      </div>

      <Card className="mt-6">
        <CardHeader title="Services métier" description={`Un service est plafonné à ${d.critical_cap} % tant qu'un écart critique y reste ouvert.`} />
        {d.services.length === 0 ? <Empty title="Aucun service">Créez un service et rattachez-y vos actifs dans « Services ».</Empty> : (
          <div className="grid gap-4 p-5 md:grid-cols-2 xl:grid-cols-3">
            {d.services.map((s: any) => (
              <div key={s.id} className="rounded-2xl border border-slate-200 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div><div className="font-medium">{s.name}</div><div className="text-xs text-slate-500">Criticité {s.criticality}/5</div></div>
                  <ScoreBadge value={s.score?.value} band={s.band} />
                </div>
                <div className="mt-3 h-1.5 rounded-full bg-slate-100"><div className="h-1.5 rounded-full bg-brand-500" style={{ width: `${s.score?.value ?? 0}%` }} /></div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {s.tags.map((t: string) => <Badge key={t}>{TAGS[t] ?? t}</Badge>)}
                  {s.score?.capped && <Badge tone="red">Plafonné</Badge>}
                </div>
                {s.score && <div className="mt-2 text-xs text-slate-500">Couverture {s.score.verified}/{s.score.applicable}</div>}
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}
