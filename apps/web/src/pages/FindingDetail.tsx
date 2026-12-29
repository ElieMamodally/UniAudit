import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { RefreshCw, CheckCircle2, UserPlus, Pencil } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Dialog, ErrorBox, Field, Input, MapBadge, Notice, PageHeader, Select, Spinner, Textarea } from "@/components/ui";
import { PRIORITY, STATE, fmtDate, fmtDateTime } from "@/lib/utils";
import { EvidenceDialog } from "./Results";

const EVENTS: Record<string, string> = {
  detected: "Détecté", persisted: "Toujours présent", regressed: "Réapparu avant clôture", to_verify: "Conforme une fois : à vérifier",
  closed: "Clos (2 contrôles conformes)", reopened: "Rouvert", qualified: "Constat qualifié", declared_fixed: "Correction déclarée",
};

export default function FindingDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => api(`/findings/${id}`) });
  const [editing, setEditing] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const [evidence, setEvidence] = useState(false);
  const [comment, setComment] = useState("");
  const refresh = () => { qc.invalidateQueries({ queryKey: ["finding", id] }); qc.invalidateQueries({ queryKey: ["findings"] }); };
  const retest = useMutation({ mutationFn: () => api(`/findings/${id}/retest`, { method: "POST" }), onSuccess: () => { fixed.reset(); setTimeout(refresh, 1500); } });
  const fixed = useMutation({ mutationFn: () => api(`/findings/${id}/mark-fixed`, { body: {} }), onSuccess: () => { retest.reset(); refresh(); } });
  const addComment = useMutation({ mutationFn: () => api(`/findings/${id}/comments`, { body: { body: comment } }), onSuccess: () => { setComment(""); refresh(); } });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const f = q.data;
  return (
    <>
      <PageHeader title={`${f.control} – ${f.title}`}
        description={<span className="flex flex-wrap items-center gap-2"><Link className="hover:underline" to={`/inventaire/${f.asset.id}`}>{f.asset.name}</Link> · <MapBadge map={STATE} value={f.state} /><MapBadge map={PRIORITY} value={f.priority} />
          {f.ticket && <Badge>Ticket #{f.ticket.number}</Badge>}</span>}
        actions={<>
          {can("findings.comment") && f.state !== "closed" && <Button variant="secondary" loading={fixed.isPending} onClick={() => fixed.mutate()}><CheckCircle2 className="h-4 w-4" />Déclarer corrigé</Button>}
          {can("findings.retest") && <Button loading={retest.isPending} onClick={() => retest.mutate()}><RefreshCw className="h-4 w-4" />Contre-vérifier</Button>}
        </>} />
      <ErrorBox error={retest.error || fixed.error} />
      {fixed.isSuccess && <Notice className="mb-4">Correction déclarée et ajoutée à l'historique. L'écart sera clos après deux résultats conformes consécutifs : lancez une contre-vérification pour le confirmer.</Notice>}
      {retest.isSuccess && <Notice className="mb-4">Contre-vérification lancée : seul ce contrôle est réexécuté sur cet actif.</Notice>}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Constat" description={f.constat.auto_generated ? (f.validated ? "Validé par un auditeur" : "Généré automatiquement, à valider par un auditeur") : "Rédigé par un auditeur"}
            actions={can("findings.qualify") && <Button size="sm" variant="secondary" onClick={() => setEditing(true)}><Pencil className="h-3.5 w-3.5" />Qualifier</Button>} />
          <CardBody className="space-y-4 text-sm">
            {([["Situation constatée", f.constat.situation], ["Critère de référence", f.constat.criterion], ["Risque", f.constat.risk], ["Recommandation", f.constat.recommendation]] as const).map(([l, t]) => (
              <section key={l}><h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">{l}</h4><p className="whitespace-pre-line text-slate-800">{t}</p></section>
            ))}
            {f.evidence && <button className="text-xs text-brand-700 hover:underline" onClick={() => setEvidence(true)}>Voir la preuve · SHA-256 {f.evidence.sha256.slice(0, 16)}…</button>}
          </CardBody>
        </Card>
        <div className="space-y-6">
          <Card>
            <CardHeader title="Suivi" actions={can("findings.assign") && f.ticket && <Button size="sm" variant="secondary" onClick={() => setAssigning(true)}><UserPlus className="h-3.5 w-3.5" />Assigner</Button>} />
            <CardBody className="space-y-2 text-sm">
              <div className="flex justify-between"><span className="text-slate-500">Responsable</span><span>{f.ticket?.assignee ?? "—"}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Échéance</span><span>{fmtDate(f.ticket?.due_date)}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Ouvert le</span><span>{fmtDate(f.opened_at)}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Dernière détection</span><span>{fmtDate(f.last_seen_at)}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Conformes consécutifs</span><span>{f.consecutive_compliant} / 2</span></div>
              <div className="pt-2 text-xs text-slate-500">Référentiels : {Object.entries(f.frameworks).map(([k, v]: any) => `${k.toUpperCase()} ${v.join(", ")}`).join(" · ")}</div>
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Historique" />
            <ol className="space-y-3 px-5 py-4 text-xs">
              {f.events.map((e: any, i: number) => (
                <li key={i} className="border-l-2 border-slate-200 pl-3"><div className="font-medium text-slate-700">{EVENTS[e.event] ?? e.event}</div>
                  <div className="text-slate-500">{fmtDateTime(e.at)}{e.user && ` · ${e.user}`}</div>{e.comment && <div className="text-slate-600">{e.comment}</div>}</li>
              ))}
            </ol>
          </Card>
        </div>
      </div>
      <Card className="mt-6">
        <CardHeader title="Commentaires" />
        <CardBody className="space-y-3">
          {f.comments.map((c: any, i: number) => <div key={i} className="rounded-md bg-slate-50 p-3 text-sm"><div className="text-xs text-slate-500">{c.user} · {fmtDateTime(c.at)}</div><p className="mt-1 whitespace-pre-line">{c.body}</p></div>)}
          {can("findings.comment") && (
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); addComment.mutate(); }}>
              <Input placeholder="Ajouter un commentaire…" value={comment} onChange={(e) => setComment(e.target.value)} />
              <Button disabled={!comment.trim()} loading={addComment.isPending}>Envoyer</Button>
            </form>
          )}
        </CardBody>
      </Card>
      {editing && <QualifyDialog f={f} onClose={() => { setEditing(false); refresh(); }} />}
      {assigning && <AssignDialog f={f} onClose={() => { setAssigning(false); refresh(); }} />}
      {evidence && <EvidenceDialog id={f.evidence.id} onClose={() => setEvidence(false)} />}
    </>
  );
}

function QualifyDialog({ f, onClose }: { f: any; onClose: () => void }) {
  const [v, setV] = useState({ ...f.constat, priority: f.priority, validate_constat: true });
  const m = useMutation({ mutationFn: () => api(`/findings/${f.id}`, { method: "PATCH", body: { situation: v.situation, criterion: v.criterion, risk: v.risk, recommendation: v.recommendation, priority: v.priority, validate_constat: v.validate_constat } }), onSuccess: onClose });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Qualifier le constat" description="Une situation reformulée n'est plus réécrite automatiquement par les audits suivants." wide>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        {(["situation", "criterion", "risk", "recommendation"] as const).map((k) => (
          <Field key={k} label={{ situation: "Situation", criterion: "Critère", risk: "Risque", recommendation: "Recommandation" }[k]}>
            <Textarea value={v[k]} onChange={(e) => setV({ ...v, [k]: e.target.value })} /></Field>
        ))}
        <Field label="Priorité"><Select value={v.priority} onChange={(e) => setV({ ...v, priority: e.target.value })}>{Object.entries(PRIORITY).map(([k, p]) => <option key={k} value={k}>{p.label}</option>)}</Select></Field>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={v.validate_constat} onChange={(e) => setV({ ...v, validate_constat: e.target.checked })} />Valider le constat</label>
        <ErrorBox error={m.error} />
        <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}

function AssignDialog({ f, onClose }: { f: any; onClose: () => void }) {
  const members = useQuery({ queryKey: ["members"], queryFn: () => api("/organizations/current/members") });
  const [assignee, setAssignee] = useState(f.ticket?.assignee_id ?? "");
  const [due, setDue] = useState(f.ticket?.due_date ?? "");
  const m = useMutation({ mutationFn: () => api(`/findings/${f.id}/assign`, { body: { assignee_id: assignee || null, due_date: due || null } }), onSuccess: onClose });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Assigner l'écart">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label="Responsable"><Select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
          <option value="">Non assigné</option>{members.data?.filter((x: any) => !x.revoked && ["tech_lead", "org_admin", "auditor"].includes(x.role)).map((x: any) => <option key={x.user_id} value={x.user_id}>{x.full_name || x.email} ({x.role_label})</option>)}
        </Select></Field>
        <Field label="Échéance"><Input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></Field>
        <ErrorBox error={m.error} />
        <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}
