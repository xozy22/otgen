import { QueryClient } from "@tanstack/react-query";

export class ApiError extends Error {
  status: number;
  details: unknown;
  constructor(status: number, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

function messageFrom(detail: unknown, fallback: string): string {
  if (!detail) return fallback;
  if (typeof detail === "string") return detail;
  if (typeof detail === "object" && detail && "message" in detail) return String((detail as { message: string }).message);
  if (Array.isArray(detail)) return detail.map((d) => d.msg ?? String(d)).join("; ");
  return fallback;
}

export async function api<T = unknown>(path: string, options: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, headers, ...rest } = options;
  const res = await fetch(`/api/v1${path}`, {
    credentials: "same-origin",
    headers: { ...(json !== undefined ? { "Content-Type": "application/json" } : {}), ...headers },
    body: json !== undefined ? JSON.stringify(json) : rest.body,
    ...rest,
  });
  if (res.status === 401 && !path.startsWith("/auth/") && !path.startsWith("/setup")) {
    if (!location.pathname.startsWith("/login") && !location.pathname.startsWith("/setup")) {
      location.href = `/login?next=${encodeURIComponent(location.pathname)}`;
    }
  }
  if (!res.ok) {
    let body: { detail?: unknown } = {};
    try {
      body = await res.json();
    } catch {
      /* not json */
    }
    throw new ApiError(res.status, messageFrom(body.detail, `Request failed (${res.status})`), body.detail);
  }
  const type = res.headers.get("content-type") ?? "";
  return (type.includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

export const get = <T,>(path: string) => api<T>(path);
export const post = <T,>(path: string, json?: unknown) => api<T>(path, { method: "POST", json: json ?? {} });
export const put = <T,>(path: string, json: unknown) => api<T>(path, { method: "PUT", json });
export const patch = <T,>(path: string, json: unknown) => api<T>(path, { method: "PATCH", json });
export const del = <T,>(path: string) => api<T>(path, { method: "DELETE" });

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2, staleTime: 5_000 },
  },
});
