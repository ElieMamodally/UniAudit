import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import { Spinner } from "@/components/ui";
import Layout from "@/components/Layout";
import Login, { MfaSetup } from "@/pages/Login";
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

export default function App() {
  const { me, loading } = useAuth();
  if (loading) return <Spinner />;
  return (
    <Routes>
      <Route path="/invitation" element={<AcceptInvitation />} />
      <Route path="/reinitialisation" element={<ResetPassword />} />
      {!me ? (
        <Route path="*" element={<Login />} />
      ) : !me.mfa_ok ? (
        <Route path="*" element={<MfaSetup />} />
      ) : (
        <Route element={<Layout />}>
          <Route index element={<Home />} />
          <Route path="/tableau-de-bord" element={<Dashboard />} />
          <Route path="/services" element={<Services />} />
          <Route path="/inventaire" element={<Assets />} />
          <Route path="/inventaire/:id" element={<AssetDetail />} />
          <Route path="/audits" element={<Audits />} />
          <Route path="/resultats" element={<Results />} />
          <Route path="/ecarts" element={<Findings />} />
          <Route path="/ecarts/:id" element={<FindingDetail />} />
          <Route path="/rapports" element={<Reports />} />
          <Route path="/controles" element={<Controls />} />
          <Route path="/administration" element={<Admin />} />
          <Route path="/plateforme" element={<Platform />} />
          <Route path="/aucune-organisation" element={<div className="p-10 text-sm text-slate-600">Vous n'êtes membre d'aucune organisation active. Contactez votre administrateur.</div>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      )}
    </Routes>
  );
}
