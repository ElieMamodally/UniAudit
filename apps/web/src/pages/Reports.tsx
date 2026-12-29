import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileText, Download, ShieldCheck, ShieldAlert, Upload } from "lucide-react";
import { api, download } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Empty, ErrorBox, Field, Input, Notice, PageHeader, Select, Spinner, Table, Td, Th } from "@/components/ui";
import { fmtDate, fmtDateTime, pct } from "@/lib/utils";

const TYPES: Record<string, [string, string]> = {
  executive: ["Synthèse direction", "Score, tendance, trois risques majeurs, services."],
  technical: ["Plan de correction technique", "Écarts par actif, actions et tickets."],
  audit: ["Rapport d'audit", "Constats complets (situation, critère, risque, recommandation) et résultats."],
  external: ["Dossier auditeur externe", "Registre des preuves avec empreintes SHA-256."],
};

export default function Reports() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["reports"], queryFn: () => api("/reports") });
  const today = new Date().toISOString().slice(0, 10);
  const ago = new Date(Date.now() - 90 * 86400e3).toISOString().slice(0, 10);
  const [v, setV] = useState({ type: "executive", start: ago, end: today });
  const gen = useMutation({
    mutationFn: () => api("/reports", { body: { type: v.type, period_start: `${v.start}T00:00:00Z`, period_end: `${v.end}T23:59:59Z` } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["reports"] }),
  });
  const [check, setCheck] = useState<any>(null);
  const verify = useMutation({
    mutationFn: (file: File) => { const form = new FormData(); form.append("file", file); return api("/reports/verify", { form }); },
    onSuccess: setCheck,
  });
  return (
    <>
      <PageHeader title="Rapports" description="PDF horodatés, avec périmètre, couverture, contrôles non vérifiés et limites. L'empreinte SHA-256 de chaque rapport est conservée." />
      <div className="grid gap-6 lg:grid-cols-3">
        {can("reports.generate") && (
          <Card>
            <CardHeader title="Générer un rapport" />
            <CardBody>
              <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); gen.mutate(); }}>
                <Field label="Type" hint={TYPES[v.type][1]}><Select value={v.type} onChange={(e) => setV({ ...v, type: e.target.value })}>{Object.entries(TYPES).map(([k, [l]]) => <option key={k} value={k}>{l}</option>)}</Select></Field>
                <div className="grid grid-cols-2 gap-2">
                  <Field label="Du"><Input type="date" value={v.start} onChange={(e) => setV({ ...v, start: e.target.value })} /></Field>
                  <Field label="Au"><Input type="date" value={v.end} onChange={(e) => setV({ ...v, end: e.target.value })} /></Field>
                </div>
                <ErrorBox error={gen.error} />
                {gen.isPending && <Notice pending>Génération du PDF en cours. Cela peut prendre une vingtaine de secondes.</Notice>}
                {gen.isSuccess && <Notice>Rapport généré. Il est disponible dans « Rapports émis ».</Notice>}
                <Button className="w-full" loading={gen.isPending}><FileText className="h-4 w-4" />Générer le PDF</Button>
              </form>
            </CardBody>
          </Card>
        )}
        <Card className={can("reports.generate") ? "lg:col-span-2" : "lg:col-span-3"}>
          <CardHeader title="Rapports émis" actions={
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-full border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-50">
              <Upload className="h-3.5 w-3.5" />Vérifier un PDF reçu
              <input type="file" accept="application/pdf" className="sr-only" onChange={(e) => e.target.files?.[0] && verify.mutate(e.target.files[0])} />
            </label>} />
          {check && (
            <div className={`mx-5 mt-4 rounded-md p-3 text-sm ${check.known ? "bg-emerald-50 text-emerald-800" : "bg-red-50 text-red-700"}`}>
              {check.known ? <><ShieldCheck className="mr-1 inline h-4 w-4" />Rapport authentique : {check.report.title}</> : <><ShieldAlert className="mr-1 inline h-4 w-4" />Aucun rapport émis ne correspond à ce fichier.</>}
              <div className="mt-1 break-all font-mono text-xs">{check.sha256}</div>
            </div>
          )}
          {list.isLoading ? <Spinner /> : list.data?.length === 0 ? <Empty title="Aucun rapport" /> : (
            <Table>
              <thead><tr><Th>Rapport</Th><Th>Période</Th><Th>Score / couverture</Th><Th>Émis le</Th><Th /></tr></thead>
              <tbody>{list.data?.map((r: any) => (
                <tr key={r.id}>
                  <Td><div className="font-medium">{r.type_label}</div><div className="font-mono text-[11px] text-slate-400">{r.sha256.slice(0, 20)}…</div></Td>
                  <Td className="text-xs">{fmtDate(r.period_start)} → {fmtDate(r.period_end)}</Td>
                  <Td className="text-xs">{pct(r.coverage.score)} · {r.coverage.verified}/{r.coverage.applicable}</Td>
                  <Td className="text-xs">{fmtDateTime(r.created_at)}</Td>
                  <Td className="text-right"><Button size="sm" variant="secondary" onClick={() => download(`/reports/${r.id}/download`, "rapport.pdf")}><Download className="h-3.5 w-3.5" />PDF</Button></Td>
                </tr>
              ))}</tbody>
            </Table>
          )}
        </Card>
      </div>
      <p className="mt-4 text-xs text-slate-500"><Badge>Rappel</Badge> Les rattachements aux référentiels ne valent pas certification ; l'interprétation finale revient à un auditeur humain.</p>
    </>
  );
}
