import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { LayoutDashboard, Network, Server, PlayCircle, AlertOctagon, FileText, ListChecks, Settings, Building2, LogOut, Menu, X, ClipboardList } from "lucide-react";
import { useAuth } from "@/lib/auth";
import { Logo } from "@/components/Brand";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/tableau-de-bord", label: "Tableau de bord", icon: LayoutDashboard, perm: "dashboard.read" },
  { to: "/services", label: "Services", icon: Network, perm: "assets.read" },
  { to: "/inventaire", label: "Inventaire", icon: Server, perm: "assets.read" },
  { to: "/audits", label: "Audits", icon: PlayCircle, perm: "audits.read" },
  { to: "/resultats", label: "Résultats et preuves", icon: ClipboardList, perm: "results.read" },
  { to: "/ecarts", label: "Écarts", icon: AlertOctagon, perm: "findings.read" },
  { to: "/rapports", label: "Rapports", icon: FileText, perm: null },
  { to: "/controles", label: "Contrôles", icon: ListChecks, perm: "controls.read" },
  { to: "/administration", label: "Administration", icon: Settings, perm: "audit_logs.read" },
];

export default function Layout() {
  const { me, org, can, selectOrg, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  useEffect(() => setOpen(false), [pathname]);
  return (
    <div className="flex h-full flex-col lg:flex-row lg:p-3">
      <div className="flex items-center justify-between bg-navy-900 px-5 py-3 text-white lg:hidden">
        <Logo />
        <button onClick={() => setOpen(!open)} aria-expanded={open} aria-controls="menu" aria-label={open ? "Fermer le menu" : "Ouvrir le menu"} className="flex h-10 w-10 items-center justify-center rounded-full bg-white text-slate-900">
          {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>
      <aside id="menu" className={cn("shrink-0 flex-col overflow-y-auto bg-navy-900 text-slate-300 lg:flex lg:w-64 lg:rounded-[1.75rem]", open ? "flex flex-1 pt-3 lg:flex-none" : "hidden")}>
        <Logo subtitle="Audit de sécurité continu" className="hidden px-6 py-6 text-white lg:flex" />
        {me && me.organizations.length > 0 && (
          <div className="px-4 pb-4">
            <label className="sr-only" htmlFor="org">Organisation</label>
            <select id="org" value={org?.id} onChange={(e) => selectOrg(e.target.value)}
              className="w-full rounded-xl border border-navy-700 bg-navy-800 px-2 py-1.5 text-sm text-white focus:outline-none focus:ring-2 focus:ring-brand-500/40">
              {me.organizations.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
            </select>
            {org && <div className="mt-1.5 px-1 text-[11px] text-slate-400">{org.role_label} · profil {org.profile === "ecommerce" ? "e-commerce" : "PME"}</div>}
          </div>
        )}
        <nav className="flex-1 space-y-0.5 px-3">
          {NAV.filter((n) => (n.perm ? can(n.perm) : !!org)).map((n) => (
            <NavLink key={n.to} to={n.to}
              className={({ isActive }) => cn("flex items-center gap-3 rounded-full px-4 py-2.5 text-sm transition-colors",
                isActive ? "bg-white font-medium text-slate-900" : "hover:bg-navy-800/60 hover:text-white")}>
              <n.icon className="h-4 w-4" />{n.label}
            </NavLink>
          ))}
          {me?.is_platform_admin && (
            <NavLink to="/plateforme" className={({ isActive }) => cn("mt-4 flex items-center gap-3 rounded-full px-4 py-2.5 text-sm transition-colors", isActive ? "bg-white font-medium text-slate-900" : "hover:bg-navy-800/60 hover:text-white")}>
              <Building2 className="h-4 w-4" />Plateforme
            </NavLink>
          )}
        </nav>
        <div className="border-t border-navy-800 px-6 py-5">
          <div className="truncate text-sm text-white">{me?.full_name || me?.email}</div>
          <div className="truncate text-xs text-slate-400">{me?.email}</div>
          <button onClick={logout} className="mt-3 flex items-center gap-2 text-xs text-slate-400 hover:text-white"><LogOut className="h-3.5 w-3.5" />Se déconnecter</button>
        </div>
      </aside>
      <main className={cn("min-w-0 flex-1 overflow-y-auto lg:block", open && "hidden")}>
        <div className="mx-auto max-w-7xl px-4 py-6 sm:px-8 sm:py-8"><Outlet /></div>
      </main>
    </div>
  );
}
