import type { JsonProp } from "@/lib/types";
import { Field, Input, Select, Switch } from "./ui";

/** Renders a form for a plugin's JSON Schema (``properties``) - new plugins need no frontend changes. */
export function SchemaForm({ schema, value, onChange }: {
  schema?: { properties?: Record<string, JsonProp> }; value: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void;
}) {
  const props = schema?.properties ?? {};
  const keys = Object.keys(props);
  if (!keys.length) return null;
  const set = (k: string, v: unknown) => {
    const next = { ...value };
    if (v === "" || v === undefined || v === null) delete next[k];
    else next[k] = v;
    onChange(next);
  };
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {keys.map((k) => {
        const p = props[k];
        const label = p.title ?? k;
        const current = value[k];
        const placeholder = p.default !== undefined ? String(Array.isArray(p.default) ? p.default.join(", ") : p.default) : "";
        if (p.type === "boolean") {
          return <div key={k} className="sm:col-span-2"><Switch checked={Boolean(current ?? p.default)} onChange={(v) => set(k, v)} label={label} /></div>;
        }
        if (p.enum) {
          return <Field key={k} label={label}><Select value={String(current ?? p.default ?? "")} onChange={(v) => set(k, v)} options={p.enum.map((e) => ({ value: e, label: e }))} /></Field>;
        }
        if (p.type === "array") {
          return (
            <Field key={k} label={label} hint="Comma separated" className="sm:col-span-2">
              <Input className="mono" placeholder={placeholder} value={Array.isArray(current) ? current.join(", ") : ""}
                onChange={(e) => set(k, e.target.value ? e.target.value.split(",").map((x) => x.trim()).filter(Boolean) : undefined)} />
            </Field>
          );
        }
        const numeric = p.type === "integer" || p.type === "number";
        return (
          <Field key={k} label={label}>
            <Input type={numeric ? "number" : "text"} placeholder={placeholder} value={current === undefined ? "" : String(current)}
              onChange={(e) => set(k, numeric ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value)} />
          </Field>
        );
      })}
    </div>
  );
}
