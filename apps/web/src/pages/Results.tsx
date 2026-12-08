import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Download, FileArchive, ShieldCheck, ShieldAlert, Lock } from "lucide-react";
import { api, download } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, Dialog, Empty, ErrorBox, Input, MapBadge, PageHeader, Pager, Select, Spinner, Table, Td, Th } from "@/components/ui";
import { ACCESS, STATUS, fmtDateTime } from "@/lib/utils";

export default function Results() {
  const { can } = useAuth();
  const [params] = useSearchParams();
  const [status, setStatus] = useState("");
  const [control, setControl] = useState("");
  const [page, setPage] = useState(1);
  const [evidence, setEvidence] = useState<string | null>(null);
  const assetId = params.get("asset_id") ?? "";
  const qs = new URLSearchParams({ page: String(page), size: "50" });
  if (status) qs.set("status", status);
  if (control) qs.set("control", control.toUpperCase());
  if (assetId) qs.set("asset_id", assetId);
  const q = useQuery({ queryKey: ["results", qs.toString()], queryFn: () => api(`/results?${qs}`) });
  return (
    <>
      <PageHeader title="Résultats et preuves" description="Chaque résultat est horodaté, rattaché à une version de contrôle et à une preuve SHA-256 en ajout seul."
        actions={<>
          {can("export.csv") && <Button variant="secondary" onClick={() => download("/exports/results.csv", "resultats.csv")}><Download className="h-4 w-4" />CSV</Button>}
          {can("evidence.export") && <Button variant="secondary" onClick={() => download(`/exports/evidence.zip${assetId ? `?asset_id=${assetId}` : ""}`, "preuves.zip")}><FileArchive className="h-4 w-4" />Archive des preuves</Button>}
        </>} />
      <div className="mb-4 flex flex-wrap gap-2">
        <Select className="w-48" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value); }} aria-label="Statut">
          <option value="">Tous les statuts</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </Select>
        <Input className="w-40" placeholder="Contrôle (ex. WEB-01)" value={control} onChange={(e) => { setPage(1); setControl(e.target.value); }} />
      </div>
      <Card>
        {q.isLoading ? <Spinner /> : q.error ? <div className="p-5"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty title="Aucun résultat" /> : (
          <>
            <Table>
              <thead><tr><Th>Date</Th><Th>Actif</Th><Th>Contrôle</Th><Th>Statut</Th><Th>Constat</Th><Th>Accès</Th><Th>Preuve</Th></tr></thead>
              <tbody>{q.data.items.map((r: any) => (
                <tr key={r.id}>
                  <Td className="whitespace-nowrap text-xs">{fmtDateTime(r.checked_at)}</Td>
                  <Td className="text-xs">{r.asset}</Td>
                  <Td className="font-medium">{r.control}<span className="text-xs text-slate-400"> v{r.control_version}</span></Td>
                  <Td><MapBadge map={STATUS} value={r.status} /></Td>
                  <Td className="max-w-md text-xs text-slate-600">{r.message}</Td>
                  <Td className="text-xs">{ACCESS[r.access_level]}</Td>
                  <Td>{r.evidence && <button className="font-mono text-xs text-brand-700 hover:underline" onClick={() => setEvidence(r.evidence.id)}>{r.evidence.sha256.slice(0, 12)}…</button>}
                    {r.evidence?.legal_hold && <Lock className="ml-1 inline h-3 w-3 text-amber-600" />}</Td>
                </tr>
              ))}</tbody>
            </Table>
            <Pager page={page} size={50} total={q.data.total} onPage={setPage} />
          </>
        )}
      </Card>
      {evidence && <EvidenceDialog id={evidence} onClose={() => setEvidence(null)} />}
    </>
  );
}

export function EvidenceDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["evidence", id], queryFn: () => api(`/evidence/${id}`) });
  const hold = useMutation({ mutationFn: (v: boolean) => api(`/evidence/${id}/legal-hold`, { method: "PUT", body: { legal_hold: v } }), onSuccess: () => qc.invalidateQueries({ queryKey: ["evidence", id] }) });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Preuve" wide>
      {q.isLoading ? <Spinner /> : q.data && (
        <div className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            {q.data.integrity_ok ? <Badge tone="green"><ShieldCheck className="mr-1 h-3 w-3" />Intégrité vérifiée</Badge> : <Badge tone="red"><ShieldAlert className="mr-1 h-3 w-3" />Empreinte différente</Badge>}
            {q.data.legal_hold && <Badge tone="amber">Conservation légale</Badge>}
            <span className="text-xs text-slate-500">collectée le {fmtDateTime(q.data.created_at)}</span>
          </div>
          <div className="break-all font-mono text-xs text-slate-600">SHA-256 : {q.data.sha256}</div>
          <pre className="max-h-96 overflow-auto rounded-md bg-navy-950 p-3 text-xs text-slate-100">{JSON.stringify(q.data.content, null, 2)}</pre>
          {can("findings.qualify") && <Button size="sm" variant="secondary" loading={hold.isPending} onClick={() => hold.mutate(!q.data.legal_hold)}>
            <Lock className="h-3.5 w-3.5" />{q.data.legal_hold ? "Lever la conservation légale" : "Placer sous conservation légale"}</Button>}
        </div>
      )}
    </Dialog>
  );
}
