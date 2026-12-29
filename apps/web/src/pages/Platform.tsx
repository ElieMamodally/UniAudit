import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge, Button, Card, CardHeader, Dialog, ErrorBox, Field, Input, PageHeader, Select, Spinner, Table, Td, Th } from "@/components/ui";
import { fmtDate } from "@/lib/utils";

export default function Platform() {
  const { me, refresh } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["platform-orgs"], queryFn: () => api("/admin/organizations"), enabled: !!me?.is_platform_admin });
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<{ id: string; name: string } | null>(null);
  const status = useMutation({ mutationFn: ({ id, s }: any) => api(`/admin/organizations/${id}`, { method: "PATCH", body: { status: s } }), onSuccess: () => qc.invalidateQueries({ queryKey: ["platform-orgs"] }) });
  const sync = useMutation({ mutationFn: () => api("/admin/library/sync", { method: "POST" }) });
  if (!me?.is_platform_admin) return <p className="text-sm text-slate-600">Réservé à l'administrateur de la plateforme.</p>;
  return (
    <>
      <PageHeader title="Plateforme" description="Organisations hébergées et bibliothèque de contrôles. L'administrateur plateforme n'accède pas aux données des organisations dont il n'est pas membre."
        actions={<>
          <Button variant="secondary" loading={sync.isPending} onClick={() => sync.mutate()}><RefreshCw className="h-4 w-4" />Synchroniser la bibliothèque</Button>
          <Button onClick={() => setCreating(true)}><Plus className="h-4 w-4" />Nouvelle organisation</Button>
        </>} />
      {sync.data && <p className="mb-4 text-sm text-brand-700">{sync.data.controls} contrôles · {sync.data.new_versions} nouvelle(s) version(s) enregistrée(s).</p>}
      <ErrorBox error={sync.error || status.error} />
      <Card>
        <CardHeader title="Organisations" />
        {q.isLoading ? <Spinner /> : (
          <Table>
            <thead><tr><Th>Nom</Th><Th>Profil</Th><Th>Membres</Th><Th>Créée le</Th><Th>Statut</Th><Th /></tr></thead>
            <tbody>{q.data?.map((o: any) => (
              <tr key={o.id}>
                <Td className="font-medium">{o.name}</Td><Td>{o.profile_title}</Td><Td className="tabular">{o.members}</Td><Td className="text-xs">{fmtDate(o.created_at)}</Td>
                <Td>{o.status === "active" ? <Badge tone="green">Active</Badge> : <Badge tone="red">Suspendue</Badge>}</Td>
                <Td className="whitespace-nowrap text-right">{o.deletable && <Button size="sm" variant="ghost" className="text-red-700 hover:bg-red-50" onClick={() => setDeleting(o)}><Trash2 className="h-3.5 w-3.5" />Supprimer</Button>}<Button size="sm" variant="ghost" onClick={() => status.mutate({ id: o.id, s: o.status === "active" ? "suspended" : "active" })}>{o.status === "active" ? "Suspendre" : "Réactiver"}</Button></Td>
              </tr>
            ))}</tbody>
          </Table>
        )}
      </Card>
      {creating && <CreateOrg onClose={() => { setCreating(false); refresh(); }} />}
      {deleting && <DeleteOrg org={deleting} onClose={() => setDeleting(null)} />}
    </>
  );
}

function DeleteOrg({ org, onClose }: { org: { id: string; name: string }; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const m = useMutation({
    mutationFn: () => api(`/admin/organizations/${org.id}/delete`, { body: { confirm_name: name } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["platform-orgs"] }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Supprimer « ${org.name} »`} description="Suppression définitive. Les invitations en attente seront annulées ; la trace reste dans le journal de la plateforme.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label={`Pour confirmer, saisissez le nom : ${org.name}`}><Input required autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <ErrorBox error={m.error} />
        <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button variant="danger" loading={m.isPending} disabled={name.trim() !== org.name.trim()}>Supprimer définitivement</Button></div>
      </form>
    </Dialog>
  );
}

function CreateOrg({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [v, setV] = useState({ name: "", profile: "pme", admin_email: "" });
  const m = useMutation({ mutationFn: () => api("/admin/organizations", { body: { ...v, sector: v.profile, admin_email: v.admin_email || null } }), onSuccess: () => qc.invalidateQueries({ queryKey: ["platform-orgs"] }) });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Nouvelle organisation">
      {m.data ? (
        <div className="space-y-3 text-sm"><p>Organisation créée.</p>{m.data.invitation_link && <p className="break-all rounded bg-slate-50 p-2 font-mono text-xs">{m.data.invitation_link}</p>}<div className="flex justify-end"><Button onClick={onClose}>Fermer</Button></div></div>
      ) : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
          <Field label="Nom"><Input required value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
          <Field label="Profil sectoriel"><Select value={v.profile} onChange={(e) => setV({ ...v, profile: e.target.value })}><option value="pme">PME de services</option><option value="ecommerce">E-commerce</option></Select></Field>
          <Field label="Administrateur à inviter (facultatif)"><Input type="email" value={v.admin_email} onChange={(e) => setV({ ...v, admin_email: e.target.value })} /></Field>
          <ErrorBox error={m.error} />
          <div className="flex justify-end gap-2"><Button type="button" variant="secondary" onClick={onClose}>Annuler</Button><Button loading={m.isPending}>Créer</Button></div>
        </form>
      )}
    </Dialog>
  );
}
