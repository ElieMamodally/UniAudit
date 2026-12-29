import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import { Spinner } from "@/components/ui";
import Layout from "@/components/Layout";
import Login, { MfaSetup } from "@/pages/Login";
import Landing from "@/pages/Landing";
import { AcceptInvitation, ResetPassword } from "@/pages/Public";
import Dashboard from "@/pages/Dashboard";
import Services from "@/pages/Services";
import Assets from "@/pages/Assets";
import AssetDetail from "@/pages/AssetDetail";
import Audits from "@/pages/Audits";
import Findings from "@/pages/Findings";
import FindingDetail from "@/pages/FindingDetail";
import Reports from "@/pages/Reports";
import Controls from "@/pages/Controls";
import Admin from "@/pages/Admin";
import Platform from "@/pages/Platform";
import Results from "@/pages/Results";

function Home() {
  const { org, me } = useAuth();
  if (!org) return <Navigate to={me?.is_platform_admin ? "/plateforme" : "/aucune-organisation"} replace />;
  if (org.role === "external_auditor") return <Navigate to="/resultats" replace />;
  return <Navigate to={org.role === "tech_lead" ? "/ecarts" : "/tableau-de-bord"} replace />;
}

/** Page accessible seulement avec la permission donnée ; sinon retour à l'accueil du rôle. */
function Guard({ perm, children }: { perm: string; children: ReactNode }) {
  const { can, me } = useAuth();
  const ok = perm === "platform" ? !!me?.is_platform_admin : can(perm);
  return ok ? <>{children}</> : <Navigate to="/" replace />;
}

export default function App() {
  const { me, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-full items-center justify-center bg-navy-900">
        <Spinner />
      </div>
    );
  }
  return (
    <Routes>
      <Route path="/invitation" element={<AcceptInvitation />} />
      <Route path="/reinitialisation" element={<ResetPassword />} />
      {!me ? (
        <>
          <Route path="/" element={<Landing />} />
          <Route path="/connexion" element={<Login />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </>
      ) : !me.mfa_ok ? (
        <Route path="*" element={<MfaSetup />} />
      ) : (
        <Route element={<Layout />}>
          <Route index element={<Home />} />
          <Route path="/tableau-de-bord" element={<Guard perm="dashboard.read"><Dashboard /></Guard>} />
          <Route path="/services" element={<Guard perm="assets.read"><Services /></Guard>} />
          <Route path="/inventaire" element={<Guard perm="assets.read"><Assets /></Guard>} />
          <Route path="/inventaire/:id" element={<Guard perm="assets.read"><AssetDetail /></Guard>} />
          <Route path="/audits" element={<Guard perm="audits.read"><Audits /></Guard>} />
          <Route path="/resultats" element={<Guard perm="results.read"><Results /></Guard>} />
          <Route path="/ecarts" element={<Guard perm="findings.read"><Findings /></Guard>} />
          <Route path="/ecarts/:id" element={<Guard perm="findings.read"><FindingDetail /></Guard>} />
          <Route path="/rapports" element={<Reports />} />
          <Route path="/controles" element={<Guard perm="controls.read"><Controls /></Guard>} />
          <Route path="/administration" element={<Guard perm="audit_logs.read"><Admin /></Guard>} />
          <Route path="/plateforme" element={<Guard perm="platform"><Platform /></Guard>} />
          <Route path="/aucune-organisation" element={<div className="p-10 text-sm text-slate-600">Vous n'êtes membre d'aucune organisation active. Contactez votre administrateur.</div>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      )}
    </Routes>
  );
}
