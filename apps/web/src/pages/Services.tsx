import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, Link2, X } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardHeader, Dialog, Empty, ErrorBox, Field, Input, PageHeader, ScoreBadge, Select, Spinner, Textarea } from "@/components/ui";
import { ASSET_TYPE } from "@/lib/utils";

const TAGS = [["internet_exposed", "Exposé à Internet"], ["payment", "Traite des paiements"], ["personal_data", "Données personnelles"]];
const ROLES: Record<string, string> = { frontend: "Frontal", hosting: "Hébergement", database: "Base de données" };

export default function Services() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const services = useQuery({ queryKey: ["services"], queryFn: () => api("/services") });
  const assets = useQuery({ queryKey: ["assets"], queryFn: () => api("/assets") });
  const [edit, setEdit] = useState<any>(null);
  const [linkFor, setLinkFor] = useState<any>(null);
  const unlink = useMutation({
    mutationFn: ({ s, a }: any) => api(`/services/${s}/assets/${a}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["services"] }),
  });
  if (services.isLoading) return <Spinner />;
  return (
    <>
      <PageHeader title="Services métier" description="Regroupez vos actifs par service (boutique, site vitrine, extranet…) : les scores et corrélations sont calculés par service."
        actions={can("assets.write") && <Button onClick={() => setEdit({ name: "", description: "", criticality: 3, tags: [] })}><Plus className="h-4 w-4" />Nouveau service</Button>} />
      <ErrorBox error={services.error} />
      {services.data?.length === 0 && <Card><Empty title="Aucun service">Un service relie un site, son serveur d'hébergement et sa base de données.</Empty></Card>}
      <div className="grid gap-4 lg:grid-cols-2">
        {services.data?.map((s: any) => (
          <Card key={s.id}>
            <CardHeader title={s.name} description={s.description || `Criticité ${s.criticality}/5`}
              actions={<><ScoreBadge value={s.score?.value} band={s.score?.band} />
                {can("assets.write") && <Button size="sm" variant="ghost" onClick={() => setEdit(s)}>Modifier</Button>}</>} />
            <div className="px-5 py-3">
              <div className="mb-3 flex flex-wrap gap-1">{s.tags.map((t: string) => <Badge key={t} tone="brand">{TAGS.find((x) => x[0] === t)?.[1]}</Badge>)}{s.score?.capped && <Badge tone="red">Plafonné (écart critique)</Badge>}</div>
              <ul className="divide-y divide-slate-100">
                {s.assets.map((a: any) => (
                  <li key={a.id} className="flex items-center justify-between py-2 text-sm">
                    <Link to={`/inventaire/${a.id}`} className="hover:text-brand-700">{a.name} <span className="text-xs text-slate-500">· {ASSET_TYPE[a.type]}</span></Link>
                    <span className="flex items-center gap-2"><Badge>{ROLES[a.role]}</Badge>
                      {can("assets.write") && <button aria-label="Retirer" className="text-slate-400 hover:text-red-600" onClick={() => unlink.mutate({ s: s.id, a: a.id })}><X className="h-4 w-4" /></button>}</span>
                  </li>
                ))}
                {s.assets.length === 0 && <li className="py-2 text-sm text-slate-500">Aucun actif rattaché.</li>}
              </ul>
              {can("assets.write") && <Button size="sm" variant="secondary" className="mt-3" onClick={() => setLinkFor(s)}><Link2 className="h-4 w-4" />Rattacher un actif</Button>}
            </div>
          </Card>
        ))}
      </div>
      {edit && <ServiceDialog service={edit} onClose={() => setEdit(null)} />}
      {linkFor && <LinkDialog service={linkFor} assets={assets.data ?? []} onClose={() => setLinkFor(null)} />}
    </>
  );
}

function ServiceDialog({ service, onClose }: { service: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = useState({ name: service.name, description: service.description ?? "", criticality: service.criticality, tags: service.tags as string[] });
  const m = useMutation({
    mutationFn: () => service.id ? api(`/services/${service.id}`, { method: "PATCH", body: v }) : api("/services", { body: v }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["services"] }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={service.id ? "Modifier le service" : "Nouveau service"}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label="Nom"><Input required value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Description"><Textarea value={v.description} onChange={(e) => setV({ ...v, description: e.target.value })} /></Field>
        <Field label="Criticité métier (1 à 5)"><Select value={v.criticality} onChange={(e) => setV({ ...v, criticality: +e.target.value })}>{[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</Select></Field>
        <fieldset className="space-y-1"><legend className="text-xs font-medium text-slate-700">Caractéristiques (utilisées par les règles de corrélation)</legend>
          {TAGS.map(([k, l]) => (
            <label key={k} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={v.tags.includes(k)}
              onChange={(e) => setV({ ...v, tags: e.target.checked ? [...v.tags, k] : v.tags.filter((t) => t !== k) })} />{l}</label>
          ))}
        </fieldset>
        <ErrorBox error={m.error} />
        <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}

function LinkDialog({ service, assets, onClose }: { service: any; assets: any[]; onClose: () => void }) {
  const qc = useQueryClient();
  const linked = new Set(service.assets.map((a: any) => a.id));
  const free = assets.filter((a) => !linked.has(a.id));
  const [assetId, setAssetId] = useState(free[0]?.id ?? "");
  const [role, setRole] = useState("frontend");
  const m = useMutation({
    mutationFn: () => api(`/services/${service.id}/assets`, { body: { asset_id: assetId, role } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["services"] }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Rattacher un actif à « ${service.name} »`}>
      {free.length === 0 ? <p className="text-sm text-slate-600">Tous les actifs sont déjà rattachés.</p> : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
          <Field label="Actif"><Select value={assetId} onChange={(e) => setAssetId(e.target.value)}>{free.map((a) => <option key={a.id} value={a.id}>{a.name} ({ASSET_TYPE[a.type]})</option>)}</Select></Field>
          <Field label="Rôle dans le service"><Select value={role} onChange={(e) => setRole(e.target.value)}>{Object.entries(ROLES).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select></Field>
          <ErrorBox error={m.error} />
          <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Rattacher</Button></div>
        </form>
      )}
    </Dialog>
  );
}
