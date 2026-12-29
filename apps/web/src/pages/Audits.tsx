import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, CalendarClock, Plus, Trash2, Ban } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardHeader, Dialog, Empty, ErrorBox, Field, Input, MapBadge, PageHeader, Pager, Select, Spinner, Table, Td, Th } from "@/components/ui";
import { ASSET_TYPE, RUN_STATUS, STATUS, fmtDateTime } from "@/lib/utils";

const TRIGGER: Record<string, string> = { manual: "Manuel", scheduled: "Planifié", retest: "Contre-vérification" };

export default function Audits() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [page, setPage] = useState(1);
  const [launching, setLaunching] = useState(false);
  const [scheduling, setScheduling] = useState<any>(null);
  const runs = useQuery({
    queryKey: ["audits", page], queryFn: () => api(`/audits?page=${page}&size=20`),
    refetchInterval: (q) => (q.state.data?.items?.some((r: any) => ["queued", "running"].includes(r.status)) ? 2000 : false),
  });
  const schedules = useQuery({ queryKey: ["schedules"], queryFn: () => api("/schedules") });
  const cancel = useMutation({ mutationFn: (id: string) => api(`/audits/${id}/cancel`, { method: "POST" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["audits"] }) });
  const delSchedule = useMutation({ mutationFn: (id: string) => api(`/schedules/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["schedules"] }) });
  return (
    <>
      <PageHeader title="Audits" description="Exécutions manuelles, planifiées et contre-vérifications. Une cible ne reçoit jamais deux audits simultanés."
        actions={can("audits.run") && <Button onClick={() => setLaunching(true)}><Play className="h-4 w-4" />Nouvel audit</Button>} />
      <Card>
        <CardHeader title="Historique" />
        {runs.isLoading ? <Spinner /> : runs.data?.items.length === 0 ? <Empty title="Aucun audit" /> : (
          <>
            <Table>
              <thead><tr><Th>Date</Th><Th>Déclenchement</Th><Th>Statut</Th><Th>Progression</Th><Th>Résumé</Th><Th /></tr></thead>
              <tbody>
                {runs.data?.items.map((r: any) => {
                  const p = r.progress.total ? Math.round((r.progress.done / r.progress.total) * 100) : 0;
                  return (
                    <tr key={r.id}>
                      <Td className="text-xs">{fmtDateTime(r.created_at)}</Td>
                      <Td>{TRIGGER[r.trigger] ?? r.trigger}</Td>
                      <Td><MapBadge map={RUN_STATUS} value={r.status} />{r.error && <div className="mt-1 max-w-xs text-xs text-red-600">{r.error}</div>}</Td>
                      <Td className="w-44"><div className="h-1.5 rounded-full bg-slate-100"><div className="h-1.5 rounded-full bg-brand-500 transition-all" style={{ width: `${p}%` }} /></div>
                        <div className="mt-1 text-xs text-slate-500">{r.progress.done}/{r.progress.total} contrôles</div></Td>
                      <Td className="text-xs">
                        {Object.entries(r.summary?.assets ?? {}).map(([name, counts]: any) => (
                          <div key={name} className="mb-1"><span className="font-medium">{name}</span>{" "}
                            {Object.entries(counts).map(([s, n]: any) => <span key={s} className="mr-1"><MapBadge map={STATUS} value={s} /> {n}</span>)}</div>
                        ))}
                        {r.summary?.refused?.map((x: any) => <div key={x.asset} className="text-red-600">{x.asset} : {x.reason}</div>)}
                        {r.summary?.new_findings > 0 && <Badge tone="red">{r.summary.new_findings} nouvel(s) écart(s)</Badge>}
                      </Td>
                      <Td>{can("audits.run") && ["queued", "running"].includes(r.status) && !r.cancel_requested &&
                        <Button size="sm" variant="ghost" onClick={() => cancel.mutate(r.id)}><Ban className="h-3.5 w-3.5" />Annuler</Button>}</Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
            <Pager page={page} size={20} total={runs.data?.total ?? 0} onPage={setPage} />
          </>
        )}
      </Card>

      <Card className="mt-6">
        <CardHeader title="Planifications" description="Expressions cron en UTC ; une exécution par heure au maximum. Seules les cibles à propriété validée sont auditées."
          actions={can("schedules.manage") && <Button size="sm" variant="secondary" onClick={() => setScheduling({ name: "", cron: "0 2 * * 1", asset_ids: null, target_type: "", enabled: true })}><Plus className="h-4 w-4" />Planifier</Button>} />
        {schedules.data?.length === 0 ? <Empty title="Aucune planification" /> : (
          <Table>
            <thead><tr><Th>Nom</Th><Th>Cron</Th><Th>Périmètre</Th><Th>Prochaine exécution</Th><Th>Dernière</Th><Th /></tr></thead>
            <tbody>{schedules.data?.map((s: any) => (
              <tr key={s.id}>
                <Td className="font-medium"><CalendarClock className="mr-1 inline h-4 w-4 text-slate-400" />{s.name} {!s.enabled && <Badge>Désactivée</Badge>}</Td>
                <Td><code className="text-xs">{s.cron}</code></Td>
                <Td className="text-xs">{s.asset_ids ? `${s.asset_ids.length} actif(s)` : s.target_type === "linux" ? "Tous les serveurs" : s.target_type === "web" ? "Tous les sites" : "Tous les actifs"}</Td>
                <Td className="text-xs">{fmtDateTime(s.next_run_at)}</Td>
                <Td className="text-xs">{fmtDateTime(s.last_run_at)}</Td>
                <Td className="text-right">{can("schedules.manage") && <>
                  <Button size="sm" variant="ghost" onClick={() => setScheduling(s)}>Modifier</Button>
                  <Button size="icon" variant="ghost" aria-label="Supprimer" onClick={() => delSchedule.mutate(s.id)}><Trash2 className="h-4 w-4 text-red-600" /></Button></>}</Td>
              </tr>
            ))}</tbody>
          </Table>
        )}
      </Card>
      {launching && <LaunchDialog onClose={() => setLaunching(false)} />}
      {scheduling && <ScheduleDialog schedule={scheduling} onClose={() => setScheduling(null)} />}
    </>
  );
}

function AssetPicker({ value, onChange, onlyValidated }: { value: string[]; onChange: (v: string[]) => void; onlyValidated?: boolean }) {
  const assets = useQuery({ queryKey: ["assets"], queryFn: () => api("/assets") });
  if (assets.isLoading) return <Spinner />;
  return (
    <div className="max-h-64 space-y-1 overflow-y-auto rounded-2xl border border-slate-200 p-2">
      {assets.data?.map((a: any) => {
        const ok = a.ownership_status === "validated";
        return (
          <label key={a.id} className={`flex items-center gap-2 rounded px-2 py-1 text-sm ${!ok && onlyValidated ? "opacity-50" : "hover:bg-slate-50"}`}>
            <input type="checkbox" disabled={!ok && onlyValidated} checked={value.includes(a.id)}
              onChange={(e) => onChange(e.target.checked ? [...value, a.id] : value.filter((x) => x !== a.id))} />
            {a.name} <span className="text-xs text-slate-500">{ASSET_TYPE[a.type]}{!ok && " · propriété non validée"}</span>
          </label>
        );
      })}
    </div>
  );
}

function LaunchDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [ids, setIds] = useState<string[]>([]);
  const m = useMutation({ mutationFn: () => api("/audits", { body: { asset_ids: ids } }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["audits"] }); onClose(); } });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Lancer un audit" description="Lecture seule : aucune modification n'est apportée aux cibles.">
      <AssetPicker value={ids} onChange={setIds} onlyValidated />
      <div className="mt-3"><ErrorBox error={m.error} /></div>
      <div className="mt-4 flex justify-end gap-2"><Button variant="secondary" onClick={onClose}>Annuler</Button><Button disabled={!ids.length} loading={m.isPending} onClick={() => m.mutate()}>Lancer</Button></div>
    </Dialog>
  );
}

function ScheduleDialog({ schedule, onClose }: { schedule: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = useState({ name: schedule.name, cron: schedule.cron, target_type: schedule.target_type ?? "", enabled: schedule.enabled });
  const [ids, setIds] = useState<string[]>(schedule.asset_ids ?? []);
  const m = useMutation({
    mutationFn: () => {
      const body = { ...v, target_type: v.target_type || null, asset_ids: ids.length ? ids : null };
      return schedule.id ? api(`/schedules/${schedule.id}`, { method: "PUT", body }) : api("/schedules", { body });
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["schedules"] }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={schedule.id ? "Modifier la planification" : "Nouvelle planification"} wide>
      <form className="grid gap-4 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label="Nom"><Input required value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Expression cron (UTC)" hint="« 0 2 * * 1 » = chaque lundi à 2 h"><Input required value={v.cron} onChange={(e) => setV({ ...v, cron: e.target.value })} /></Field>
        <Field label="Type de cible"><Select value={v.target_type} onChange={(e) => setV({ ...v, target_type: e.target.value })}>
          <option value="">Tous</option><option value="linux">Serveurs Linux</option><option value="web">Sites et applications</option></Select></Field>
        <label className="flex items-center gap-2 self-end pb-2 text-sm"><input type="checkbox" checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} />Active</label>
        <div className="md:col-span-2"><Field label="Actifs (aucun = tous les actifs validés du type choisi)"><AssetPicker value={ids} onChange={setIds} /></Field></div>
        <div className="md:col-span-2"><ErrorBox error={m.error} /></div>
        <div className="flex justify-end gap-2 md:col-span-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}
