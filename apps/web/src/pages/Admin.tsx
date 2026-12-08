import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as Tabs from "@radix-ui/react-tabs";
import { UserPlus } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardBody, CardHeader, Dialog, Empty, ErrorBox, Field, Input, PageHeader, Select, Spinner, Table, Td, Th, Textarea } from "@/components/ui";
import { ROLE, fmtDate, fmtDateTime } from "@/lib/utils";

export default function Admin() {
  const { can } = useAuth();
  const tabs = [
    can("org.manage") && ["settings", "Paramètres"],
    can("members.read") && ["members", "Membres"],
    can("audit_logs.read") && ["logs", "Journal d'activité"],
  ].filter(Boolean) as [string, string][];
  return (
    <>
      <PageHeader title="Administration" />
      <Tabs.Root defaultValue={tabs[0]?.[0]}>
        <Tabs.List className="mb-6 flex gap-1 border-b border-slate-200">
          {tabs.map(([k, l]) => <Tabs.Trigger key={k} value={k} className="-mb-px border-b-2 border-transparent px-4 py-2 text-sm text-slate-600 data-[state=active]:border-brand-500 data-[state=active]:font-medium data-[state=active]:text-slate-900">{l}</Tabs.Trigger>)}
        </Tabs.List>
        <Tabs.Content value="settings"><Settings /></Tabs.Content>
        <Tabs.Content value="members"><Members /></Tabs.Content>
        <Tabs.Content value="logs"><Logs /></Tabs.Content>
      </Tabs.Root>
    </>
  );
}

function Settings() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["org"], queryFn: () => api("/organizations/current") });
  const [v, setV] = useState<any>(null);
  const m = useMutation({
    mutationFn: () => api("/organizations/current", { method: "PATCH", body: {
      thresholds: { green: +v.green, orange: +v.orange }, retention_days: +v.retention_days,
      alert_emails: v.alert_emails.split(/[\s,;]+/).filter(Boolean),
    } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["org"] }); setV(null); },
  });
  if (q.isLoading) return <Spinner />;
  const o = q.data;
  const form = v ?? { green: o.thresholds.green, orange: o.thresholds.orange, retention_days: o.retention_days, alert_emails: o.alert_emails.join(", ") };
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader title="Organisation" />
        <CardBody className="space-y-2 text-sm">
          <div className="flex justify-between"><span className="text-slate-500">Nom</span><span>{o.name}</span></div>
          <div className="flex justify-between"><span className="text-slate-500">Profil</span><span>{o.profile_title}</span></div>
          <div className="flex justify-between gap-4"><span className="text-slate-500">Référentiels</span><span className="text-right">{o.frameworks.join(", ")}</span></div>
          <div className="flex justify-between"><span className="text-slate-500">Plafond si écart critique</span><span>{o.critical_cap} %</span></div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Seuils, rétention et alertes" />
        <CardBody>
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Seuil vert (%)"><Input type="number" value={form.green} onChange={(e) => setV({ ...form, green: e.target.value })} /></Field>
              <Field label="Seuil orange (%)"><Input type="number" value={form.orange} onChange={(e) => setV({ ...form, orange: e.target.value })} /></Field>
            </div>
            <Field label="Rétention des résultats et preuves (jours)" hint="Les preuves sous conservation légale ne sont jamais purgées."><Input type="number" min={30} value={form.retention_days} onChange={(e) => setV({ ...form, retention_days: e.target.value })} /></Field>
            <Field label="Destinataires des alertes" hint="Écart critique, audit en échec, certificat proche de l'expiration. Aucun secret n'est envoyé."><Textarea value={form.alert_emails} onChange={(e) => setV({ ...form, alert_emails: e.target.value })} /></Field>
            <ErrorBox error={m.error} />
            <div className="flex justify-end"><Button disabled={!v} loading={m.isPending}>Enregistrer</Button></div>
          </form>
        </CardBody>
      </Card>
    </div>
  );
}

function Members() {
  const { can, me } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["members"], queryFn: () => api("/organizations/current/members") });
  const [inviting, setInviting] = useState(false);
  const update = useMutation({ mutationFn: ({ id, body }: any) => api(`/organizations/current/members/${id}`, { method: "PATCH", body }), onSuccess: () => qc.invalidateQueries({ queryKey: ["members"] }) });
  return (
    <Card>
      <CardHeader title="Membres" description="Principe du moindre privilège ; un auditeur externe a toujours un accès à durée limitée."
        actions={can("org.manage") && <Button size="sm" onClick={() => setInviting(true)}><UserPlus className="h-4 w-4" />Inviter</Button>} />
      <ErrorBox error={update.error} />
      {q.isLoading ? <Spinner /> : (
        <Table>
          <thead><tr><Th>Utilisateur</Th><Th>Rôle</Th><Th>MFA</Th><Th>Expiration</Th><Th /></tr></thead>
          <tbody>{q.data.map((m: any) => (
            <tr key={m.id} className={m.revoked ? "opacity-50" : ""}>
              <Td><div className="font-medium">{m.full_name || "—"}</div><div className="text-xs text-slate-500">{m.email}</div></Td>
              <Td>{can("org.manage") && !m.revoked && m.user_id !== me?.id ? (
                <Select className="w-52" value={m.role} onChange={(e) => update.mutate({ id: m.id, body: { role: e.target.value } })}>{Object.entries(ROLE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
              ) : m.role_label}</Td>
              <Td>{m.mfa_enabled ? <Badge tone="green">Active</Badge> : <Badge>Non</Badge>}</Td>
              <Td className="text-xs">{m.revoked ? "Révoqué" : fmtDate(m.expires_at)}</Td>
              <Td className="text-right">{can("org.manage") && !m.revoked && m.user_id !== me?.id && <Button size="sm" variant="ghost" onClick={() => update.mutate({ id: m.id, body: { revoke: true } })}>Révoquer</Button>}</Td>
            </tr>
          ))}</tbody>
        </Table>
      )}
      {inviting && <InviteDialog onClose={() => setInviting(false)} />}
    </Card>
  );
}

function InviteDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = useState({ email: "", role: "reader", expires_in_days: "" });
  const m = useMutation({
    mutationFn: () => api("/organizations/current/members", { body: { email: v.email, role: v.role, expires_in_days: v.expires_in_days ? +v.expires_in_days : null } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["members"] }),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Inviter un membre">
      {m.data ? (
        <div className="space-y-3 text-sm">
          <p>{m.data.added ? "Le compte existant a été ajouté à l'organisation." : "Invitation envoyée (lien valable 7 jours)."}</p>
          {m.data.invitation_link && <p className="break-all rounded bg-slate-50 p-2 font-mono text-xs">{m.data.invitation_link}</p>}
          <div className="flex justify-end"><Button onClick={onClose}>Fermer</Button></div>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
          <Field label="Adresse e-mail"><Input type="email" required value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field>
          <Field label="Rôle"><Select value={v.role} onChange={(e) => setV({ ...v, role: e.target.value })}>{Object.entries(ROLE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select></Field>
          <Field label="Durée d'accès (jours)" hint={v.role === "external_auditor" ? "Obligatoire pour un auditeur externe." : "Laisser vide pour un accès permanent."}>
            <Input type="number" min={1} max={365} required={v.role === "external_auditor"} value={v.expires_in_days} onChange={(e) => setV({ ...v, expires_in_days: e.target.value })} /></Field>
          <ErrorBox error={m.error} />
          <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Inviter</Button></div>
        </form>
      )}
    </Dialog>
  );
}

function Logs() {
  const [action, setAction] = useState("");
  const q = useQuery({ queryKey: ["logs", action], queryFn: () => api(`/organizations/current/audit-logs?limit=300${action ? `&action=${action}` : ""}`) });
  return (
    <Card>
      <CardHeader title="Journal d'activité" description="En ajout seul ; adresses IP pseudonymisées."
        actions={<Select className="w-52" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Type d'action">
          <option value="">Toutes les actions</option><option value="audit">Audits</option><option value="asset">Actifs</option><option value="ownership">Propriété</option>
          <option value="credential">Accès</option><option value="finding">Écarts</option><option value="member">Membres</option><option value="control">Contrôles</option><option value="report">Rapports</option><option value="export">Exports</option>
        </Select>} />
      {q.isLoading ? <Spinner /> : q.data.length === 0 ? <Empty title="Aucun événement" /> : (
        <Table>
          <thead><tr><Th>Date</Th><Th>Action</Th><Th>Objet</Th><Th>Détail</Th><Th>IP</Th></tr></thead>
          <tbody>{q.data.map((l: any) => (
            <tr key={l.id}>
              <Td className="whitespace-nowrap text-xs">{fmtDateTime(l.created_at)}</Td>
              <Td><code className="text-xs">{l.action}</code></Td>
              <Td className="text-xs">{l.object_type}</Td>
              <Td className="max-w-md truncate font-mono text-[11px] text-slate-500" title={JSON.stringify(l.detail)}>{JSON.stringify(l.detail)}</Td>
              <Td className="font-mono text-[11px] text-slate-400">{l.ip}</Td>
            </tr>
          ))}</tbody>
        </Table>
      )}
    </Card>
  );
}
