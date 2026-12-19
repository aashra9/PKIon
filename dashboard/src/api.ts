import type {
  CaResponse,
  CertificateSummary,
  Health,
  IssuanceOptions,
  IssuedCertificate,
  IssueRequest,
  Metrics,
  PqcReport,
  RevokedCertificate,
} from "./types";

const TOKEN_KEY = "pkion_token";

export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? "";
}

export function setToken(token: string): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { authorization: `Bearer ${token}` } : {};
}

async function parseError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    const detail = body?.detail;
    if (typeof detail === "string") return detail;
    if (detail && typeof detail === "object") {
      return detail.message ?? JSON.stringify(detail);
    }
    return JSON.stringify(body);
  } catch {
    return response.statusText;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init);
  if (!response.ok) {
    throw new Error(`${response.status} ${await parseError(response)}`);
  }
  return (await response.json()) as T;
}

const json = { "content-type": "application/json" };

export const api = {
  health: () => request<Health>("/health"),
  metrics: () => request<Metrics>("/metrics"),
  options: () => request<IssuanceOptions>("/issuance/options"),
  ca: () => request<CaResponse>("/ca"),
  certificates: () => request<CertificateSummary[]>("/certificates"),
  issue: (body: IssueRequest) =>
    request<IssuedCertificate>("/certificates", {
      method: "POST",
      headers: { ...json, ...authHeaders() },
      body: JSON.stringify(body),
    }),
  revoke: (serial: string, reason: string) =>
    request<RevokedCertificate>(`/certificates/${serial}/revoke`, {
      method: "POST",
      headers: { ...json, ...authHeaders() },
      body: JSON.stringify({ reason }),
    }),
  pqcReport: (iterations: number) =>
    request<PqcReport>(`/pqc/report?iterations=${iterations}`),
  pqcMarkdownUrl: (iterations: number) =>
    `/pqc/report?iterations=${iterations}&format=markdown`,
};
