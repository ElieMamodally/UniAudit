import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { Plus, Globe, Server, AppWindow } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Button, Card, Dialog, Empty, ErrorBox, Field, Input, MapBadge, PageHeader, ScoreBadge, Select, Spinner, Table, Td, Th } from "@/components/ui";
import { ASSET_TYPE, OWNERSHIP } from "@/lib/utils";

const ICON: Record<string, any> = { server: Server, website: Globe, application: AppWindow };

export default function Assets() {
  const { can } = useAuth();
  const [type, setType] = useState("");
  const [creating, setCreating] = useState(false);
  const q = useQuery({ queryKey: ["assets", type], queryFn: () => api(`/assets${type ? `?type=${type}` : ""}`) });
  return (
    <>
      <PageHeader title="Inventaire" description="Serveurs, sites et applications de votre organisation. Aucun audit n'est possible avant la validation de propriété."
        actions={<>
          <Select className="w-44" value={type} onChange={(e) => setType(e.target.value)} aria-label="Filtrer par type">
            <option value="">Tous les types</option>{Object.entries(ASSET_TYPE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </Select>
          {can("assets.write") && <Button onClick={() => setCreating(true)}><Plus className="h-4 w-4" />Ajouter un actif</Button>}
        </>} />
      <Card>
        {q.isLoading ? <Spinner /> : q.error ? <div className="p-5"><ErrorBox error={q.error} /></div> : q.data.length === 0 ? (
          <Empty title="Aucun actif">Ajoutez un premier serveur ou site, puis validez sa propriété.</Empty>
        ) : (
          <Table>
            <thead><tr><Th>Actif</Th><Th>Type</Th><Th>Criticité</Th><Th>Services</Th><Th>Propriété</Th><Th className="text-right">Score</Th></tr></thead>
            <tbody>
              {q.data.map((a: any) => {
                const I = ICON[a.type];
                return (
                  <tr key={a.id} className="hover:bg-slate-50">
                    <Td><Link to={`/inventaire/${a.id}`} className="flex items-center gap-2 font-medium hover:text-brand-700"><I className="h-4 w-4 text-slate-400" />{a.name}</Link>
                      <div className="ml-6 text-xs text-slate-500">{a.address}</div></Td>
                    <Td>{ASSET_TYPE[a.type]}<div className="text-xs text-slate-500">{a.technology}</div></Td>
                    <Td className="tabular">{a.criticality}/5</Td>
                    <Td className="text-xs">{a.services.map((s: any) => s.name).join(", ") || "—"}</Td>
                    <Td><MapBadge map={OWNERSHIP} value={a.ownership_status} /></Td>
                    <Td className="text-right"><ScoreBadge value={a.score?.value} band={a.score?.band} />
                      {a.score && <div className="text-xs text-slate-500">{a.score.verified}/{a.score.applicable} vérifiés</div>}</Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
      {creating && <AssetDialog onClose={() => setCreating(false)} />}
    </>
  );
}

export function AssetDialog({ asset, onClose }: { asset?: any; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [v, setV] = useState({
    type: asset?.type ?? "website", name: asset?.name ?? "", address: asset?.address ?? "", technology: asset?.technology ?? "",
    criticality: asset?.criticality ?? 3, owner: asset?.owner ?? "", environment: asset?.environment ?? "production",
    params: JSON.stringify(asset?.params ?? {}, null, 2),
  });
  const [paramError, setParamError] = useState("");
  const m = useMutation({
    mutationFn: () => {
      let params = {};
      try { params = JSON.parse(v.params || "{}"); } catch { setParamError("JSON invalide"); throw new Error("Paramètres : JSON invalide"); }
      const body: any = { ...v, params };
      if (asset) { delete body.type; return api(`/assets/${asset.id}`, { method: "PATCH", body }); }
      return api("/assets", { body });
    },
    onSuccess: (a: any) => { qc.invalidateQueries({ queryKey: ["assets"] }); qc.invalidateQueries({ queryKey: ["asset"] }); onClose(); if (!asset) nav(`/inventaire/${a.id}`); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={asset ? "Modifier l'actif" : "Ajouter un actif"} wide
      description={asset ? "Changer l'adresse annule la validation de propriété." : undefined}>
      <form className="grid gap-4 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        {!asset && <Field label="Type"><Select value={v.type} onChange={(e) => setV({ ...v, type: e.target.value })}>{Object.entries(ASSET_TYPE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select></Field>}
        <Field label="Nom"><Input required value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Adresse" hint={v.type === "server" ? "Nom d'hôte ou IP publique" : "URL https://…"}><Input required value={v.address} onChange={(e) => setV({ ...v, address: e.target.value })} /></Field>
        <Field label="Technologie"><Input placeholder="Debian 12, WordPress…" value={v.technology} onChange={(e) => setV({ ...v, technology: e.target.value })} /></Field>
        <Field label="Criticité (1 à 5)"><Select value={v.criticality} onChange={(e) => setV({ ...v, criticality: +e.target.value })}>{[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</Select></Field>
        <Field label="Responsable"><Input value={v.owner} onChange={(e) => setV({ ...v, owner: e.target.value })} /></Field>
        <Field label="Environnement"><Select value={v.environment} onChange={(e) => setV({ ...v, environment: e.target.value })}>
          <option value="production">Production</option><option value="preproduction">Préproduction</option><option value="test">Test</option><option value="lab">Laboratoire</option></Select></Field>
        <div className="md:col-span-2">
          <Field label="Paramètres de contrôle (JSON)" error={paramError}
            hint="Ex. {&quot;allowed_ports&quot;: [22, 443], &quot;login_url&quot;: &quot;/connexion&quot;, &quot;backup_marker_path&quot;: &quot;/var/backups/.last&quot;}">
            <textarea className="h-28 w-full rounded-2xl border border-slate-300 p-2 font-mono text-xs" value={v.params} onChange={(e) => { setParamError(""); setV({ ...v, params: e.target.value }); }} />
          </Field>
        </div>
        <div className="md:col-span-2"><ErrorBox error={m.error} /></div>
        <div className="flex justify-end gap-2 md:col-span-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}
