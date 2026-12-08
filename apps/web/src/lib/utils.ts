import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...v: ClassValue[]) => twMerge(clsx(v));

export const fmtDate = (s?: string | null) =>
  s ? new Date(s).toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric" }) : "—";
export const fmtDateTime = (s?: string | null) =>
  s ? new Date(s).toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
export const pct = (v?: number | null) => (v === null || v === undefined ? "—" : `${Math.round(v)} %`);

export const STATUS: Record<string, { label: string; tone: Tone }> = {
  compliant: { label: "Conforme", tone: "green" },
  non_compliant: { label: "Non conforme", tone: "red" },
  not_applicable: { label: "Non applicable", tone: "slate" },
  not_verifiable: { label: "Non vérifiable", tone: "amber" },
  error: { label: "Erreur", tone: "purple" },
};
export const PRIORITY: Record<string, { label: string; tone: Tone }> = {
  critical: { label: "Critique", tone: "red" },
  high: { label: "Élevée", tone: "orange" },
  medium: { label: "Moyenne", tone: "amber" },
  low: { label: "Faible", tone: "sky" },
};
export const STATE: Record<string, { label: string; tone: Tone }> = {
  open: { label: "Ouvert", tone: "red" },
  persistent: { label: "Persistant", tone: "orange" },
  to_verify: { label: "À vérifier", tone: "sky" },
  closed: { label: "Clos", tone: "green" },
  reopened: { label: "Rouvert", tone: "purple" },
};
export const RUN_STATUS: Record<string, { label: string; tone: Tone }> = {
  queued: { label: "En file", tone: "slate" },
  running: { label: "En cours", tone: "sky" },
  completed: { label: "Terminé", tone: "green" },
  partial: { label: "Partiel", tone: "amber" },
  failed: { label: "Échec", tone: "red" },
  cancelled: { label: "Annulé", tone: "slate" },
};
export const BAND: Record<string, { label: string; tone: Tone }> = {
  green: { label: "Vert", tone: "green" },
  orange: { label: "Orange", tone: "orange" },
  red: { label: "Rouge", tone: "red" },
  unavailable: { label: "Indisponible", tone: "slate" },
};
export const ASSET_TYPE: Record<string, string> = { server: "Serveur Linux", website: "Site web", application: "Application web" };
export const OWNERSHIP: Record<string, { label: string; tone: Tone }> = {
  pending: { label: "À valider", tone: "amber" },
  validated: { label: "Validée", tone: "green" },
  expired: { label: "Expirée", tone: "red" },
};
export const ACCESS: Record<string, string> = {
  external: "Externe",
  test_account: "Compte de test",
  ssh_readonly: "SSH lecture seule",
  org_data: "Données de l'organisation",
};
export const ROLE: Record<string, string> = {
  org_admin: "Administrateur",
  auditor: "Auditeur interne",
  tech_lead: "Responsable technique",
  reader: "Lecteur / direction",
  external_auditor: "Auditeur externe",
};
export type Tone = "green" | "red" | "orange" | "amber" | "sky" | "slate" | "purple" | "brand";
