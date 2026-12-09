import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function ago(value?: string | null): string {
  if (!value) return "never";
  const date = new Date(value.endsWith("Z") || value.includes("+") ? value : value + "Z");
  const s = Math.round((Date.now() - date.getTime()) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return date.toLocaleDateString();
}

export function fmtDate(value?: string | null): string {
  if (!value) return "-";
  const date = new Date(value.endsWith("Z") || value.includes("+") ? value : value + "Z");
  return date.toLocaleString();
}

export function duration(start?: string | null, end?: string | null): string {
  if (!start) return "-";
  const a = new Date(start.endsWith("Z") || start.includes("+") ? start : start + "Z").getTime();
  const b = end ? new Date(end.endsWith("Z") || end.includes("+") ? end : end + "Z").getTime() : Date.now();
  const s = Math.max(0, Math.round((b - a) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

export function pct(v?: number | null, digits = 1): string {
  return v === null || v === undefined ? "-" : `${(v * 100).toFixed(digits)} %`;
}

export function num(v?: number | null, digits = 1): string {
  return v === null || v === undefined ? "-" : v.toLocaleString(undefined, { maximumFractionDigits: digits });
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

export function shortId(): string {
  return Math.random().toString(16).slice(2, 12);
}

export const OUTCOME_LABEL: Record<string, string> = {
  allow: "Allowed",
  allow_nat: "Allowed (NAT)",
  block: "Blocked",
  block_drop: "Dropped",
  block_reject: "Rejected",
  block_protocol: "Partially blocked",
  return_path_blocked: "Return path blocked",
  intermittent: "Intermittent",
  no_traffic: "No traffic",
  modify: "Modified",
  mixed: "Mixed",
  any: "Any",
};

export const CATEGORY_LABEL: Record<string, string> = {
  discovery: "Discovery", read: "Read", write: "Write", subscribe: "Subscribe", control: "Control",
  engineering: "Engineering", diagnostic: "Diagnostic", cyclic_io: "Cyclic I/O", file_transfer: "File transfer",
  session: "Session", malformed: "Malformed", other: "Other",
};
