import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, getOrg, setOrg } from "./api";

export type Org = { id: string; name: string; profile: string; role: string; role_label: string; status: string };
export type Me = {
  id: string; email: string; full_name: string; mfa_enabled: boolean; mfa_required: boolean; mfa_ok: boolean;
  is_platform_admin: boolean; organizations: Org[];
};

// Permissions côté interface (miroir de rbac.py ; l'API reste la seule source d'autorité)
const P: Record<string, string[]> = {
  "org.manage": ["org_admin"],
  "members.read": ["org_admin", "auditor"],
  "assets.read": ["org_admin", "auditor", "tech_lead", "reader"],
  "assets.write": ["org_admin"],
  "ownership.manage": ["org_admin", "auditor"],
  "credentials.manage": ["org_admin"],
  "controls.read": ["org_admin", "auditor", "tech_lead"],
  "controls.override": ["org_admin", "auditor"],
  "audits.read": ["org_admin", "auditor", "tech_lead"],
  "audits.run": ["org_admin", "auditor"],
  "schedules.manage": ["org_admin"],
  "results.read": ["org_admin", "auditor", "tech_lead", "external_auditor"],
  "evidence.export": ["org_admin", "auditor", "external_auditor"],
  "findings.read": ["org_admin", "auditor", "tech_lead"],
  "findings.qualify": ["org_admin", "auditor"],
  "findings.assign": ["org_admin", "auditor"],
  "findings.comment": ["org_admin", "auditor", "tech_lead"],
  "findings.retest": ["org_admin", "auditor", "tech_lead"],
  "reports.generate": ["org_admin", "auditor"],
  "dashboard.read": ["org_admin", "auditor", "tech_lead", "reader"],
  "audit_logs.read": ["org_admin", "auditor"],
  "export.csv": ["org_admin", "auditor", "tech_lead"],
};

type Ctx = {
  me: Me | null; loading: boolean; org: Org | null;
  refresh: () => Promise<void>; logout: () => Promise<void>; selectOrg: (id: string) => void;
  can: (perm: string) => boolean; setMe: (m: Me | null) => void;
};
const AuthContext = createContext<Ctx>(null as unknown as Ctx);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [orgId, setOrgId] = useState<string | null>(getOrg());
  const qc = useQueryClient();

  const refresh = useCallback(async () => {
    try { setMe(await api<Me>("/auth/me")); } catch { setMe(null); } finally { setLoading(false); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    const h = () => { setMe(null); qc.clear(); };
    window.addEventListener("ua:logout", h);
    return () => window.removeEventListener("ua:logout", h);
  }, [qc]);

  const org = useMemo(() => {
    if (!me) return null;
    const found = me.organizations.find((o) => o.id === orgId) ?? me.organizations[0] ?? null;
    if (found && found.id !== getOrg()) setOrg(found.id);
    return found;
  }, [me, orgId]);

  const value: Ctx = {
    me, loading, org, refresh, setMe,
    logout: async () => { try { await api("/auth/logout", { method: "POST" }); } finally { setMe(null); setOrg(null); qc.clear(); } },
    selectOrg: (id) => { setOrg(id); setOrgId(id); qc.clear(); },
    can: (perm) => !!org && (P[perm] ?? []).includes(org.role),
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
export const useAuth = () => useContext(AuthContext);
