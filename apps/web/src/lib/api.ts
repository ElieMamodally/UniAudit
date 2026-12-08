// Client HTTP : cookie de session HttpOnly, jeton CSRF renvoyé en en-tête, organisation active.
export class ApiError extends Error {
  status: number;
  code: string;
  fields?: { field: string; message: string }[];
  constructor(status: number, code: string, message: string, fields?: { field: string; message: string }[]) {
    super(message);
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

let currentOrg: string | null = localStorage.getItem("ua_org");
export const setOrg = (id: string | null) => {
  currentOrg = id;
  if (id) localStorage.setItem("ua_org", id);
  else localStorage.removeItem("ua_org");
};
export const getOrg = () => currentOrg;

function csrf(): string {
  const m = document.cookie.match(/(?:^|; )ua_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

type Opts = { method?: string; body?: unknown; form?: FormData; raw?: boolean };

export async function api<T = any>(path: string, opts: Opts = {}): Promise<T> {
  const method = opts.method ?? (opts.body !== undefined || opts.form ? "POST" : "GET");
  const headers: Record<string, string> = {};
  if (currentOrg) headers["X-Organization-Id"] = currentOrg;
  if (method !== "GET") headers["X-CSRF-Token"] = csrf();
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(`/api/v1${path}`, { method, headers, body, credentials: "same-origin" });
  if (!res.ok) {
    let data: any = {};
    try { data = await res.json(); } catch { /* corps vide */ }
    if (res.status === 401 && data.error === "unauthenticated" && !path.startsWith("/auth/")) {
      window.dispatchEvent(new Event("ua:logout"));
    }
    throw new ApiError(res.status, data.error ?? String(res.status), data.message ?? res.statusText, data.fields);
  }
  if (opts.raw) return res as unknown as T;
  const type = res.headers.get("content-type") ?? "";
  return (type.includes("json") ? res.json() : res.text()) as Promise<T>;
}

export async function download(path: string, fallbackName: string) {
  const res: Response = await api(path, { raw: true });
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") ?? "";
  const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}
