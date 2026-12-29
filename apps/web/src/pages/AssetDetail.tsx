import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ShieldCheck, KeyRound, Play, FlaskConical, Copy, Trash2, Pencil } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Dialog, Empty, ErrorBox, Field, Input, MapBadge, PageHeader, Select, Spinner, Table, Td, Th, Textarea } from "@/components/ui";
import { ACCESS, ASSET_TYPE, OWNERSHIP, STATUS, fmtDate, fmtDateTime } from "@/lib/utils";
import { AssetDialog } from "./Assets";

export default function AssetDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const nav = useNavigate();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["asset", id], queryFn: () => api(`/assets/${id}`) });
  const [editing, setEditing] = useState(false);
  const [credFor, setCredFor] = useState<string | null>(null);
  const [dry, setDry] = useState<any>(null);
  const run = useMutation({ mutationFn: () => api("/audits", { body: { asset_ids: [id] } }), onSuccess: () => nav("/audits") });
  const dryRun = useMutation({ mutationFn: () => api("/audits/dry-run", { body: { asset_ids: [id] } }), onSuccess: (d: any) => setDry(d[0]) });
  const revoke = useMutation({ mutationFn: (c: string) => api(`/assets/${id}/credentials/${c}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["asset", id] }) });
  const archive = useMutation({ mutationFn: (v: boolean) => api(`/assets/${id}`, { method: "PATCH", body: { archived: v } }), onSuccess: () => qc.invalidateQueries({ queryKey: ["asset", id] }) });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const a = q.data;
  const levels = a.target === "linux" ? ["ssh_readonly", "org_data"] : ["test_account", "org_data"];
  return (
    <>
      <PageHeader title={a.name} description={<span>{ASSET_TYPE[a.type]} · {a.address} · criticité {a.criticality}/5 {a.archived && <Badge tone="slate">Archivé</Badge>}</span>}
        actions={<>
          {can("assets.write") && <Button variant="secondary" onClick={() => setEditing(true)}><Pencil className="h-4 w-4" />Modifier</Button>}
          {can("audits.read") && <Button variant="secondary" loading={dryRun.isPending} onClick={() => dryRun.mutate()}><FlaskConical className="h-4 w-4" />Simulation</Button>}
          {can("audits.run") && <Button disabled={a.ownership_status !== "validated"} loading={run.isPending} onClick={() => run.mutate()}
            title={a.ownership_status !== "validated" ? "Validez d'abord la propriété" : undefined}><Play className="h-4 w-4" />Lancer un audit</Button>}
        </>} />
      <ErrorBox error={run.error || dryRun.error} />
      <div className="grid gap-6 lg:grid-cols-2">
        <Ownership asset={a} />
        <Card>
          <CardHeader title="Niveaux d'accès" description="Les secrets sont chiffrés et ne sont jamais réaffichés. Comptes en lecture seule uniquement." />
          <CardBody className="space-y-3">
            <div className="flex items-center justify-between rounded-2xl border border-slate-200 px-3 py-2 text-sm">
              <span>{ACCESS.external}</span><Badge tone={a.target === "web" ? "green" : "slate"}>{a.target === "web" ? "Toujours disponible" : "—"}</Badge>
            </div>
            {levels.map((l) => {
              const c = a.credentials.find((x: any) => x.access_level === l);
              return (
                <div key={l} className="flex items-center justify-between gap-2 rounded-2xl border border-slate-200 px-3 py-2 text-sm">
                  <div><div>{ACCESS[l]}</div>{c && <div className="text-xs text-slate-500">{c.label} · {fmtDate(c.rotated_at ?? c.created_at)}</div>}</div>
                  <div className="flex items-center gap-2">
                    {c ? <Badge tone="green">Configuré</Badge> : <Badge>Non configuré</Badge>}
                    {can("credentials.manage") && <Button size="sm" variant="secondary" onClick={() => setCredFor(l)}><KeyRound className="h-3.5 w-3.5" />{c ? "Remplacer" : "Configurer"}</Button>}
                    {c && can("credentials.manage") && <Button size="icon" variant="ghost" aria-label="Révoquer" onClick={() => revoke.mutate(c.id)}><Trash2 className="h-4 w-4 text-red-600" /></Button>}
                  </div>
                </div>
              );
            })}
            {a.ssh_host_fingerprint && <div className="text-xs text-slate-500">Empreinte SSH épinglée : <code className="break-all">{a.ssh_host_fingerprint}</code></div>}
          </CardBody>
        </Card>
      </div>

      <Card className="mt-6">
        <CardHeader title="Derniers résultats par contrôle" actions={can("results.read") && <Link className="text-xs text-brand-700 hover:underline" to={`/resultats?asset_id=${a.id}`}>Historique et preuves</Link>} />
        {a.results.length === 0 ? <Empty title="Aucun résultat">Lancez un premier audit une fois la propriété validée.</Empty> : (
          <Table>
            <thead><tr><Th>Contrôle</Th><Th>Statut</Th><Th>Constat</Th><Th>Date</Th></tr></thead>
            <tbody>{a.results.map((r: any) => (
              <tr key={r.id}><Td className="font-medium">{r.control}</Td><Td><MapBadge map={STATUS} value={r.status} /></Td><Td className="text-xs text-slate-600">{r.message}</Td><Td className="text-xs">{fmtDateTime(r.checked_at)}</Td></tr>
            ))}</tbody>
          </Table>
        )}
      </Card>
      {can("assets.write") && <div className="mt-6 text-right"><Button variant="ghost" size="sm" onClick={() => archive.mutate(!a.archived)}>{a.archived ? "Désarchiver" : "Archiver l'actif"}</Button></div>}

      {editing && <AssetDialog asset={a} onClose={() => setEditing(false)} />}
      {credFor && <CredentialDialog assetId={a.id} level={credFor} onClose={() => setCredFor(null)} />}
      {dry && (
        <Dialog open onOpenChange={() => setDry(null)} title="Simulation d'audit" description="Aucune requête n'est envoyée à la cible." wide>
          <p className="mb-3 text-sm">{dry.authorized ? <Badge tone="green">Cible autorisée</Badge> : <Badge tone="red">{dry.reason}</Badge>} · {dry.planned} contrôle(s) prévus
            {dry.missing_access.length > 0 && <> · accès manquants : {dry.missing_access.map((l: string) => ACCESS[l]).join(", ")}</>}</p>
          <div className="grid grid-cols-2 gap-1 text-sm md:grid-cols-3">
            {dry.controls.map((c: any) => <div key={c.id} className="flex items-center gap-2"><span className={c.will_run ? "text-emerald-600" : "text-slate-400"}>●</span>{c.id}<span className="text-xs text-slate-400">{ACCESS[c.access_level]}</span></div>)}
          </div>
        </Dialog>
      )}
    </>
  );
}

function Ownership({ asset }: { asset: any }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [method, setMethod] = useState("dns_txt");
  const [instructions, setInstructions] = useState<any>(null);
  const v = asset.ownership;
  const start = useMutation({ mutationFn: () => api(`/assets/${asset.id}/ownership`, { body: { method } }), onSuccess: (r: any) => { setInstructions(r.instructions); qc.invalidateQueries({ queryKey: ["asset", asset.id] }); } });
  const verify = useMutation({ mutationFn: () => api(`/assets/${asset.id}/ownership/${v.id}/verify`, { method: "POST" }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["asset", asset.id] }); qc.invalidateQueries({ queryKey: ["assets"] }); } });
  const copy = (t: string) => navigator.clipboard?.writeText(t);
  return (
    <Card>
      <CardHeader title="Propriété de la cible" description="Preuve que vous êtes autorisé à auditer cette adresse." actions={<MapBadge map={OWNERSHIP} value={asset.ownership_status} />} />
      <CardBody className="space-y-3 text-sm">
        {asset.ownership_status === "validated" && <p className="flex items-center gap-2 text-emerald-700"><ShieldCheck className="h-4 w-4" />Validée jusqu'au {fmtDate(asset.ownership_expires_at)}.</p>}
        {instructions && (
          <div className="space-y-2 rounded-2xl border border-brand-100 bg-brand-50 p-3 text-xs">
            <p className="font-medium text-brand-700">Jeton affiché une seule fois : notez-le maintenant.</p>
            {instructions.type === "TXT" ? (<>
              <div>Enregistrement DNS TXT sur <b>{instructions.name}</b> :</div>
              <div className="flex items-center gap-2"><code className="break-all rounded bg-white px-2 py-1">{instructions.value}</code><button onClick={() => copy(instructions.value)} aria-label="Copier"><Copy className="h-3.5 w-3.5" /></button></div>
            </>) : (<>
              <div>Publiez un fichier à l'adresse <b className="break-all">{instructions.url}</b> contenant :</div>
              <div className="flex items-center gap-2"><code className="break-all rounded bg-white px-2 py-1">{instructions.content}</code><button onClick={() => copy(instructions.content)} aria-label="Copier"><Copy className="h-3.5 w-3.5" /></button></div>
            </>)}
          </div>
        )}
        {v && !v.validated_at && (
          <div className="text-xs text-slate-600">Procédure {v.method === "dns_txt" ? "DNS" : "fichier HTTP"} lancée le {fmtDateTime(v.created_at)} (jeton {v.token_hint}…, expire le {fmtDateTime(v.token_expires_at)}).
            {v.last_error && <div className="mt-1 text-red-600">Dernière vérification : {v.last_error}</div>}</div>
        )}
        <ErrorBox error={start.error || verify.error} />
        {can("ownership.manage") && (
          <div className="flex flex-wrap items-end gap-2">
            <Select className="w-48" value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Méthode">
              <option value="dns_txt">Enregistrement DNS TXT</option><option value="http_file">Fichier HTTP</option>
            </Select>
            <Button variant="secondary" loading={start.isPending} onClick={() => start.mutate()}>{asset.ownership_status === "validated" ? "Revalider" : "Démarrer"}</Button>
            {v && !v.validated_at && <Button loading={verify.isPending} onClick={() => verify.mutate()}>Vérifier maintenant</Button>}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

const FIELDS: Record<string, [string, string, string?][]> = {
  ssh_readonly: [["username", "Utilisateur (dédié, lecture seule)"], ["port", "Port"], ["private_key", "Clé privée (recommandé)", "textarea"], ["passphrase", "Phrase de passe de la clé", "password"], ["password", "Ou mot de passe", "password"]],
  test_account: [["username", "Identifiant du compte de test"], ["password", "Mot de passe", "password"], ["login_url", "URL de connexion"], ["protected_url", "URL d'une page protégée"], ["logout_url", "URL de déconnexion"], ["logged_in_marker", "Texte visible une fois connecté"], ["session_cookie", "Nom du cookie de session"]],
};

function CredentialDialog({ assetId, level, onClose }: { assetId: string; level: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = useState<Record<string, string>>(level === "ssh_readonly" ? { port: "22" } : {});
  const [json, setJson] = useState("{\n  \"has_security_policy\": true,\n  \"incident_procedure\": true\n}");
  const m = useMutation({
    mutationFn: () => {
      let secret: any = Object.fromEntries(Object.entries(v).filter(([, x]) => x !== ""));
      if (level === "ssh_readonly") secret.port = +(secret.port ?? 22);
      if (level === "org_data") secret = JSON.parse(json);
      return api(`/assets/${assetId}/credentials`, { body: { access_level: level, secret } });
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["asset", assetId] }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Accès : ${ACCESS[level]}`} description="Le secret est chiffré côté serveur ; l'ancien est révoqué." wide>
      <form className="grid gap-3 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); m.mutate(); }} autoComplete="off">
        {level === "org_data" ? (
          <div className="md:col-span-2"><Field label="Indicateurs déclarés (JSON : valeurs simples uniquement)"><Textarea className="h-40 font-mono text-xs" value={json} onChange={(e) => setJson(e.target.value)} /></Field></div>
        ) : FIELDS[level].map(([k, label, kind]) => (
          <div key={k} className={kind === "textarea" ? "md:col-span-2" : ""}>
            <Field label={label}>{kind === "textarea"
              ? <Textarea className="h-32 font-mono text-xs" value={v[k] ?? ""} onChange={(e) => setV({ ...v, [k]: e.target.value })} />
              : <Input type={kind ?? "text"} autoComplete="new-password" value={v[k] ?? ""} onChange={(e) => setV({ ...v, [k]: e.target.value })} />}</Field>
          </div>
        ))}
        <div className="md:col-span-2"><ErrorBox error={m.error} /></div>
        <div className="flex justify-end gap-2 md:col-span-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Enregistrer</Button></div>
      </form>
    </Dialog>
  );
}
