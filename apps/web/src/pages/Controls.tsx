import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Dialog, ErrorBox, Field, Input, PageHeader, Select, Spinner, Table, Td, Th, Textarea } from "@/components/ui";
import { ACCESS } from "@/lib/utils";

const TARGET: Record<string, string> = { linux: "Serveur Linux", web: "Web" };

export default function Controls() {
  const { can } = useAuth();
  const [filter, setFilter] = useState("");
  const [target, setTarget] = useState("");
  const [detail, setDetail] = useState<string | null>(null);
  const [validator, setValidator] = useState(false);
  const q = useQuery({ queryKey: ["controls"], queryFn: () => api("/controls") });
  const rows = (q.data ?? []).filter((c: any) => (!target || c.target === target) && (!filter || `${c.id} ${c.title}`.toLowerCase().includes(filter.toLowerCase())));
  return (
    <>
      <PageHeader title="Bibliothèque de contrôles" description="Fiches YAML versionnées et validées. Une organisation peut désactiver un contrôle ou ajuster son poids, avec justification."
        actions={<Button variant="secondary" onClick={() => setValidator(true)}>Valider une fiche YAML</Button>} />
      <div className="mb-4 flex gap-2">
        <Input className="w-64" placeholder="Rechercher…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <Select className="w-44" value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Cible"><option value="">Toutes les cibles</option><option value="linux">Serveur Linux</option><option value="web">Web</option></Select>
      </div>
      <Card>
        {q.isLoading ? <Spinner /> : (
          <Table>
            <thead><tr><Th>Contrôle</Th><Th>Cible</Th><Th>Accès</Th><Th>Criticité</Th><Th>Poids</Th><Th>Référentiels</Th><Th>État</Th></tr></thead>
            <tbody>{rows.map((c: any) => (
              <tr key={c.id} className="cursor-pointer hover:bg-slate-50" onClick={() => setDetail(c.id)}>
                <Td><span className="font-medium">{c.id}</span> <span className="text-xs text-slate-400">v{c.version}</span>{c.mvp && <Badge tone="brand" className="ml-1">MVP</Badge>}<div className="text-xs text-slate-600">{c.title}</div></Td>
                <Td className="text-xs">{TARGET[c.target]}</Td>
                <Td className="text-xs">{ACCESS[c.access_level]}</Td>
                <Td className="tabular">{c.severity}/5</Td>
                <Td className="tabular">{c.weight}{c.weight !== c.default_weight && <span className="text-xs text-slate-400"> ({c.default_weight})</span>}</Td>
                <Td className="text-xs">{c.frameworks.map((f: any) => f.code.toUpperCase()).join(", ")}</Td>
                <Td>{c.enabled ? <Badge tone="green">Actif</Badge> : <Badge tone="slate">Désactivé</Badge>}</Td>
              </tr>
            ))}</tbody>
          </Table>
        )}
      </Card>
      {detail && <ControlDialog code={detail} canEdit={can("controls.override")} onClose={() => setDetail(null)} />}
      {validator && <ValidatorDialog onClose={() => setValidator(false)} />}
    </>
  );
}

function ControlDialog({ code, canEdit, onClose }: { code: string; canEdit: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["control", code], queryFn: () => api(`/controls/${code}`) });
  const [o, setO] = useState<any>(null);
  const save = useMutation({
    mutationFn: () => api(`/controls/${code}/override`, { method: "PUT", body: { enabled: o.enabled, weight: o.weight === "" ? null : +o.weight, justification: o.justification || null } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["controls"] }); qc.invalidateQueries({ queryKey: ["control", code] }); setO(null); },
  });
  const reset = useMutation({ mutationFn: () => api(`/controls/${code}/override`, { method: "DELETE" }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["controls"] }); qc.invalidateQueries({ queryKey: ["control", code] }); } });
  const c = q.data;
  return (
    <Dialog open onOpenChange={(v) => !v && onClose()} title={c ? `${c.id} – ${c.title}` : code} wide>
      {!c ? <Spinner /> : (
        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap gap-2"><Badge>{TARGET[c.target]}</Badge><Badge>{ACCESS[c.access_level]}</Badge><Badge tone="orange">Criticité {c.severity}/5 · {c.severity_label}</Badge><Badge>Poids {c.weight}</Badge></div>
          {[["Critère", c.criterion], ["Risque", c.risk], ["Recommandation", c.recommendation], ["Piste de correction", c.remediation_hint]].filter(([, t]) => t).map(([l, t]) => (
            <section key={l}><h4 className="text-xs font-semibold uppercase text-slate-500">{l}</h4><p className="whitespace-pre-line">{t}</p></section>
          ))}
          <section><h4 className="text-xs font-semibold uppercase text-slate-500">Vérification</h4>
            <pre className="overflow-auto rounded-md bg-slate-50 p-2 text-xs">{JSON.stringify(c.verification, null, 2)}</pre></section>
          <section><h4 className="text-xs font-semibold uppercase text-slate-500">Versions</h4>
            {c.versions.map((v: any) => <div key={v.version} className="font-mono text-xs">v{v.version} {v.current && "(courante)"} · {v.sha256.slice(0, 16)}…</div>)}</section>
          {canEdit && (
            <Card><CardHeader title="Configuration pour votre organisation" actions={c.overridden && <Button size="sm" variant="ghost" onClick={() => reset.mutate()}>Réinitialiser</Button>} />
              <CardBody>
                {!o ? <Button size="sm" variant="secondary" onClick={() => setO({ enabled: c.enabled, weight: c.overridden && c.weight !== c.default_weight ? c.weight : "", justification: c.justification ?? "" })}>Modifier</Button> : (
                  <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={o.enabled} onChange={(e) => setO({ ...o, enabled: e.target.checked })} />Contrôle actif</label>
                    <Field label="Poids personnalisé (1 à 10, vide = défaut)"><Input type="number" min={1} max={10} value={o.weight} onChange={(e) => setO({ ...o, weight: e.target.value })} /></Field>
                    <Field label="Justification (obligatoire pour désactiver ou changer le poids)"><Textarea value={o.justification} onChange={(e) => setO({ ...o, justification: e.target.value })} /></Field>
                    <ErrorBox error={save.error} />
                    <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={() => setO(null)}>Annuler</Button><Button loading={save.isPending}>Enregistrer</Button></div>
                  </form>
                )}
              </CardBody></Card>
          )}
        </div>
      )}
    </Dialog>
  );
}

function ValidatorDialog({ onClose }: { onClose: () => void }) {
  const [yaml, setYaml] = useState("id: WEB-99\nversion: 1\ntitle: Exemple\ntarget: web\naccess_level: external\nseverity: 3\nweight: 3\nverification:\n  connector: http\n  check: required_headers\n  expected: [x-frame-options]\ncriterion: …\nrisk: …\nrecommendation: …\n");
  const m = useMutation({ mutationFn: () => api("/controls/validate", { body: { yaml } }) });
  return (
    <Dialog open onOpenChange={(v) => !v && onClose()} title="Valider une fiche de contrôle" description="Validation du schéma et du check nommé, sans exécution. Les fiches ne contiennent jamais de commande shell." wide>
      <Textarea className="h-72 font-mono text-xs" value={yaml} onChange={(e) => setYaml(e.target.value)} />
      <div className="mt-3 flex items-center justify-between">
        <div className="text-sm">{m.data && (m.data.valid
          ? <span className="flex items-center gap-1 text-emerald-700"><CheckCircle2 className="h-4 w-4" />Fiche valide</span>
          : <div className="text-red-700"><span className="flex items-center gap-1"><XCircle className="h-4 w-4" />Fiche invalide</span><ul className="mt-1 list-disc pl-5 text-xs">{m.data.errors.map((e: string) => <li key={e}>{e}</li>)}</ul></div>)}
          <ErrorBox error={m.error} /></div>
        <Button loading={m.isPending} onClick={() => m.mutate()}>Valider</Button>
      </div>
    </Dialog>
  );
}
