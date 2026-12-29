import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { GitMerge } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Dialog, Empty, ErrorBox, Field, MapBadge, PageHeader, Pager, Select, Spinner, Table, Td, Th, Textarea } from "@/components/ui";
import { PRIORITY, STATE, fmtDate } from "@/lib/utils";

export default function Findings() {
  const { org } = useAuth();
  const [state, setState] = useState("");
  const [priority, setPriority] = useState("");
  const [closed, setClosed] = useState(false);
  const [page, setPage] = useState(1);
  const qs = new URLSearchParams({ page: String(page), size: "50" });
  if (state) qs.set("state", state);
  if (priority) qs.set("priority", priority);
  if (closed) qs.set("include_closed", "true");
  const q = useQuery({ queryKey: ["findings", qs.toString()], queryFn: () => api(`/findings?${qs}`) });
  const corr = useQuery({ queryKey: ["correlations"], queryFn: () => api("/correlations") });
  return (
    <>
      <PageHeader title="Écarts" description={org?.role === "tech_lead" ? "Écarts qui vous sont assignés." : "Un écart est ouvert par contrôle non conforme et par actif ; il n'est clos qu'après deux contrôles conformes consécutifs."} />
      {corr.data?.length > 0 && <Correlations items={corr.data} />}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Select className="w-44" value={state} onChange={(e) => { setPage(1); setState(e.target.value); }} aria-label="État">
          <option value="">Tous les états actifs</option>{Object.entries(STATE).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </Select>
        <Select className="w-44" value={priority} onChange={(e) => { setPage(1); setPriority(e.target.value); }} aria-label="Priorité">
          <option value="">Toutes priorités</option>{Object.entries(PRIORITY).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </Select>
        <label className="flex items-center gap-2 text-sm text-slate-600"><input type="checkbox" checked={closed} onChange={(e) => setClosed(e.target.checked)} />Inclure les écarts clos</label>
      </div>
      <Card>
        {q.isLoading ? <Spinner /> : q.error ? <div className="p-5"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty title="Aucun écart" /> : (
          <>
            <Table>
              <thead><tr><Th>Priorité</Th><Th>Contrôle</Th><Th>Actif</Th><Th>État</Th><Th>Ticket</Th><Th>Ouvert le</Th><Th>Occurrences</Th></tr></thead>
              <tbody>{q.data.items.map((f: any) => (
                <tr key={f.id} className="hover:bg-slate-50">
                  <Td><MapBadge map={PRIORITY} value={f.priority} /></Td>
                  <Td><Link className="font-medium hover:text-brand-700" to={`/ecarts/${f.id}`}>{f.control}</Link><div className="text-xs text-slate-600">{f.title}</div></Td>
                  <Td className="text-xs">{f.asset.name}</Td>
                  <Td><MapBadge map={STATE} value={f.state} />{f.validated && <Badge tone="brand" className="ml-1">Validé</Badge>}</Td>
                  <Td className="text-xs">{f.ticket ? <>#{f.ticket.number}<div className="text-slate-500">{f.ticket.assignee ?? "non assigné"}</div></> : "—"}</Td>
                  <Td className="text-xs">{fmtDate(f.opened_at)}</Td>
                  <Td className="tabular text-xs">{f.occurrences}{f.reopen_count > 0 && <span className="text-violet-600"> · rouvert {f.reopen_count}×</span>}</Td>
                </tr>
              ))}</tbody>
            </Table>
            <Pager page={page} size={50} total={q.data.total} onPage={setPage} />
          </>
        )}
      </Card>
    </>
  );
}

function Correlations({ items }: { items: any[] }) {
  const { can } = useAuth();
  const [review, setReview] = useState<any>(null);
  return (
    <Card className="mb-6 border-orange-200">
      <CardHeader title={<span className="flex items-center gap-2"><GitMerge className="h-4 w-4 text-orange-600" />Risques corrélés</span>}
        description="Combinaisons d'écarts qui, ensemble, créent un risque plus élevé. Elles relèvent la priorité des écarts liés." />
      <CardBody className="space-y-3">
        {items.map((c) => (
          <div key={c.id} className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-slate-200 p-3">
            <div className="max-w-3xl">
              <div className="flex items-center gap-2"><MapBadge map={PRIORITY} value={c.severity} /><span className="font-medium">{c.title}</span><span className="text-xs text-slate-500">{c.rule} · {c.service}</span></div>
              <p className="mt-1 text-sm text-slate-600">{c.justification}</p>
              {c.review_comment && <p className="mt-1 text-xs text-slate-500">Revue : {c.review_comment}</p>}
            </div>
            <div className="flex items-center gap-2">
              {c.state !== "active" && <Badge tone={c.state === "confirmed" ? "red" : "slate"}>{c.state === "confirmed" ? "Confirmé" : "Contesté"}</Badge>}
              {can("findings.qualify") && <Button size="sm" variant="secondary" onClick={() => setReview(c)}>Confirmer / contester</Button>}
            </div>
          </div>
        ))}
      </CardBody>
      {review && <ReviewDialog c={review} onClose={() => setReview(null)} />}
    </Card>
  );
}

function ReviewDialog({ c, onClose }: { c: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [decision, setDecision] = useState("confirmed");
  const [comment, setComment] = useState("");
  const m = useMutation({ mutationFn: () => api(`/correlations/${c.id}/review`, { body: { decision, comment } }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["correlations"] }); onClose(); } });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={c.title}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label="Décision"><Select value={decision} onChange={(e) => setDecision(e.target.value)}><option value="confirmed">Confirmer le risque</option><option value="contested">Contester (justification requise)</option></Select></Field>
        <Field label="Commentaire"><Textarea required minLength={3} value={comment} onChange={(e) => setComment(e.target.value)} /></Field>
        <ErrorBox error={m.error} />
        <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}
