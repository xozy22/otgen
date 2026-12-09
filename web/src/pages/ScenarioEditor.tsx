import { useMutation, useQuery } from "@tanstack/react-query";
import { ReactFlowProvider } from "@xyflow/react";
import {
  AlertTriangle, ArrowLeft, Check, ChevronDown, CircleAlert, Cloud, CopyPlus, Globe, History, Loader2, MoreHorizontal, Play,
  Plus, Search, Settings2, ShieldCheck, Trash2, X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { toast } from "sonner";
import { SchemaForm } from "@/components/SchemaForm";
import { ICONS, Topology } from "@/components/Topology";
import {
  Badge, Button, Dialog, EmptyState, Field, HelpTip, Input, Menu, PageLoader, Select, Switch, Table, Tabs, Textarea,
} from "@/components/ui";
import { get, post, put, queryClient } from "@/lib/api";
import type {
  ConnectionSpec, DeviceSpec, Expectation, Issue, NodeT, OperationStep, Profile, ProtocolT, Scenario, ScenarioSpec,
  Segment, TrafficPattern, Zone,
} from "@/lib/types";
import { CATEGORY_LABEL, OUTCOME_LABEL, ago, cn, shortId } from "@/lib/utils";
import { useStartRun } from "./Scenarios";

const DEFAULT_PATTERN: TrafficPattern = {
  type: "cyclic", interval_ms: 1000, jitter_ms: 0, rate_per_min: 60, burst_size: 10, order: "sequence", operations: [],
  reconnect_each: false, timeout_ms: 2000, start_delay_ms: 0,
};

type Sel = { kind: "device" | "connection"; id: string } | null;

// ------------------------------------------------------------------------------------------- palette
function Palette({ profiles, onAdd }: { profiles: Profile[]; onAdd: (id: string) => void }) {
  const [q, setQ] = useState("");
  const groups = useMemo(() => {
    const filtered = profiles.filter((p) => `${p.name} ${p.vendor} ${p.category}`.toLowerCase().includes(q.toLowerCase()));
    const out: Record<string, Profile[]> = {};
    for (const p of filtered) (out[p.category] ??= []).push(p);
    return out;
  }, [profiles, q]);
  const CAT: Record<string, string> = { plc: "Controllers", io: "I/O devices", rtu: "RTUs & substations", building: "Building automation",
    gateway: "Gateways", hmi: "HMI", server: "Servers", workstation: "Workstations", network: "Network", test: "Test tools" };
  return (
    <div className="flex h-full flex-col">
      <div className="p-3 border-b border-line">
        <div className="relative"><Search className="absolute left-2.5 top-2.5 size-4 text-muted" />
          <Input className="pl-8 h-9" placeholder="Search devices" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <p className="text-[11px] text-muted mt-2">Drag a device onto the canvas, or click to add.</p>
      </div>
      <div className="flex-1 overflow-y-auto p-2 space-y-3">
        {Object.entries(groups).map(([cat, items]) => (
          <div key={cat}>
            <div className="px-1.5 pb-1 text-[11px] font-medium uppercase tracking-wide text-muted">{CAT[cat] ?? cat}</div>
            {items.map((p) => {
              const Icon = ICONS[p.icon] ?? ICONS.box;
              return (
                <div key={p.id} draggable={p.available} onDragStart={(e) => { e.dataTransfer.setData("application/otgen-profile", p.id); e.dataTransfer.effectAllowed = "copy"; }}
                  onClick={() => p.available && onAdd(p.id)} title={p.available ? p.description : "A required protocol plugin is not installed"}
                  className={cn("flex items-center gap-2.5 rounded-lg px-2 py-1.5 select-none", p.available ? "cursor-grab hover:bg-panel-2 active:cursor-grabbing" : "opacity-40 cursor-not-allowed")}>
                  <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-panel-2"><Icon className="size-4 text-muted" /></div>
                  <div className="min-w-0"><div className="truncate text-[13px] font-medium">{p.name}</div><div className="truncate text-[11px] text-muted">{p.vendor || "Generic"}</div></div>
                </div>
              );
            })}
          </div>
        ))}
        <div>
          <div className="px-1.5 pb-1 text-[11px] font-medium uppercase tracking-wide text-muted">Other</div>
          <div draggable onDragStart={(e) => e.dataTransfer.setData("application/otgen-profile", "__external")} onClick={() => onAdd("__external")}
            className="flex items-center gap-2.5 rounded-lg px-2 py-1.5 cursor-grab hover:bg-panel-2">
            <div className="flex size-8 items-center justify-center rounded-lg bg-panel-2"><Globe className="size-4 text-muted" /></div>
            <div><div className="text-[13px] font-medium">External device</div><div className="text-[11px] text-muted">A real device, e.g. PLCSIM</div></div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------- connection dialog
function ConnectDialog({ pair, spec, protocols, onCreate, onClose }: {
  pair: { source: string; target: string } | null; spec: ScenarioSpec; protocols: ProtocolT[];
  onCreate: (c: ConnectionSpec) => void; onClose: () => void;
}) {
  const target = spec.devices.find((d) => d.id === pair?.target);
  const source = spec.devices.find((d) => d.id === pair?.source);
  const offered = protocols.filter((p) => p.roles.includes("client") &&
    (p.transport === "icmp" || target?.external || target?.roles.some((r) => r.protocol === p.name && r.role === "server")));
  const [protocol, setProtocol] = useState("");
  const [preset, setPreset] = useState("");
  const [expect, setExpect] = useState("none");
  useEffect(() => {
    if (!pair) return;
    const first = offered.find((p) => p.name !== "icmp") ?? offered[0];
    setProtocol(first?.name ?? "");
    setPreset(first?.presets[0]?.key ?? "");
    setExpect("none");
  }, [pair]); // eslint-disable-line
  const proto = protocols.find((p) => p.name === protocol);
  const create = () => {
    const p = proto?.presets.find((x) => x.key === preset);
    onCreate({
      id: shortId(), name: "", source: pair!.source, target: pair!.target, protocol, preset: p?.key ?? null,
      pattern: p ? { ...DEFAULT_PATTERN, ...p.pattern } : { ...DEFAULT_PATTERN, operations: proto?.operations[0] ? [{ op: proto.operations[0].name, params: {} }] : [] },
      expect: expect === "none" ? null : { outcome: expect, per_category: {}, assertions: [], evidence: [] }, enabled: true,
    });
  };
  return (
    <Dialog open={!!pair} onOpenChange={(o) => !o && onClose()} title="New connection" wide
      description={<><b>{source?.name}</b> talks to <b>{target?.name}</b></>}
      footer={<Button variant="primary" onClick={create} disabled={!protocol}>Add connection</Button>}>
      {offered.length === 0 ? (
        <EmptyState title="No common protocol" description={`${target?.name} has no server role yet. Select it and add a protocol role (e.g. Modbus server) first.`} />
      ) : (
        <div className="space-y-5">
          <Field label="Protocol">
            <div className="flex flex-wrap gap-2">
              {offered.map((p) => (
                <button key={p.name} onClick={() => { setProtocol(p.name); setPreset(p.presets[0]?.key ?? ""); }}
                  className={cn("rounded-lg border px-3 py-1.5 text-sm cursor-pointer", protocol === p.name ? "border-brand-500 bg-brand-500/8 font-medium" : "border-line hover:bg-panel-2")}>
                  {p.display_name}
                </button>
              ))}
            </div>
          </Field>
          {proto && proto.presets.length > 0 && (
            <Field label="Communication pattern">
              <div className="grid gap-2 sm:grid-cols-2">
                {proto.presets.map((p) => (
                  <button key={p.key} onClick={() => setPreset(p.key)} className={cn("rounded-lg border p-2.5 text-left cursor-pointer", preset === p.key ? "border-brand-500 bg-brand-500/5" : "border-line hover:bg-panel-2")}>
                    <div className="text-sm font-medium">{p.name}</div><div className="text-xs text-muted">{p.description}</div>
                  </button>
                ))}
              </div>
            </Field>
          )}
          <Field label={<>Expected result <HelpTip>What should your firewall do with this traffic? otgen checks it automatically after the run.</HelpTip></>}>
            <div className="flex flex-wrap gap-2">
              {[["none", "Just generate traffic"], ["allow", "Should be allowed"], ["block", "Should be blocked"]].map(([k, l]) => (
                <button key={k} onClick={() => setExpect(k)} className={cn("rounded-lg border px-3 py-1.5 text-sm cursor-pointer", expect === k ? "border-brand-500 bg-brand-500/8 font-medium" : "border-line hover:bg-panel-2")}>{l}</button>
              ))}
            </div>
          </Field>
        </div>
      )}
    </Dialog>
  );
}

// ------------------------------------------------------------------------------------------- device inspector
function DeviceInspector({ device, update, remove, segments, nodes, protocols, profiles, placement, issues }: {
  device: DeviceSpec; update: (d: DeviceSpec) => void; remove: () => void; segments: Segment[]; nodes: NodeT[];
  protocols: ProtocolT[]; profiles: Profile[]; placement?: { ip?: string; node_name?: string; mac?: string }; issues: Issue[];
}) {
  const [addRole, setAddRole] = useState("");
  const profile = profiles.find((p) => p.id === device.profile);
  const serverProtocols = protocols.filter((p) => p.roles.includes("server") && !device.roles.some((r) => r.protocol === p.name));
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div><div className="text-xs text-muted">{profile?.name ?? (device.external ? "External device" : "Device")}</div></div>
        <Button size="icon" variant="ghost" onClick={remove} aria-label="Delete device"><Trash2 className="size-4 text-red-600" /></Button>
      </div>
      {issues.map((i, k) => <div key={k} className={cn("rounded-lg px-3 py-2 text-xs", i.level === "error" ? "bg-red-500/10 text-red-700 dark:text-red-300" : "bg-amber-500/12 text-amber-800 dark:text-amber-300")}>{i.message}</div>)}
      <Field label="Name"><Input value={device.name} onChange={(e) => update({ ...device, name: e.target.value })} /></Field>
      {device.external ? (
        <Field label="IP address" hint="Address of the real device. It must be inside the allowed target networks (Settings > Safety).">
          <Input className="mono" value={device.ip ?? ""} onChange={(e) => update({ ...device, ip: e.target.value || null })} placeholder="10.10.10.50" />
        </Field>
      ) : (
        <>
          <Field label="Segment"><Select value={device.segment_id ?? ""} onChange={(v) => update({ ...device, segment_id: v || null })} placeholder="Choose a segment"
            options={segments.map((s) => ({ value: s.id, label: `${s.name} - ${s.cidr}` }))} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="IP address" hint={placement?.ip && !device.ip ? `auto: ${placement.ip}` : "empty = automatic"}>
              <Input className="mono" value={device.ip ?? ""} onChange={(e) => update({ ...device, ip: e.target.value || null })} placeholder={placement?.ip ?? "auto"} />
            </Field>
            <Field label="Node" hint={placement?.node_name && !device.node_id ? `auto: ${placement.node_name}` : "empty = automatic"}>
              <Select value={device.node_id ?? ""} onChange={(v) => update({ ...device, node_id: v || null })} placeholder="Automatic"
                options={nodes.filter((n) => n.status === "adopted").map((n) => ({ value: n.id, label: n.name }))} />
            </Field>
          </div>
          <Field label="MAC address" hint={placement?.mac && !device.mac ? `auto: ${placement.mac} (vendor prefix)` : "empty = automatic"}>
            <Input className="mono" value={device.mac ?? ""} onChange={(e) => update({ ...device, mac: e.target.value || null })} placeholder={placement?.mac ?? "auto"} />
          </Field>
        </>
      )}
      <div>
        <div className="flex items-center justify-between mb-2"><span className="text-sm font-medium">Services</span>
          {serverProtocols.length > 0 && (
            <div className="flex gap-1">
              <Select className="h-8 w-36 text-xs" value={addRole} onChange={setAddRole} placeholder="Add service" options={serverProtocols.map((p) => ({ value: p.name, label: p.display_name }))} />
              <Button size="sm" disabled={!addRole} onClick={() => { update({ ...device, roles: [...device.roles, { protocol: addRole, role: "server", params: {} }] }); setAddRole(""); }}><Plus className="size-3.5" /></Button>
            </div>
          )}
        </div>
        {device.roles.length === 0 && <p className="text-xs text-muted">No services. This device only acts as a client (e.g. an HMI).</p>}
        <div className="space-y-2">
          {device.roles.map((r, i) => {
            const proto = protocols.find((p) => p.name === r.protocol);
            return (
              <details key={i} className="group rounded-lg border border-line">
                <summary className="flex cursor-pointer items-center justify-between px-3 py-2 text-sm">
                  <span className="font-medium">{proto?.display_name ?? r.protocol} server</span>
                  <span className="flex items-center gap-1">
                    <Button size="icon" variant="ghost" onClick={(e) => { e.preventDefault(); update({ ...device, roles: device.roles.filter((_, k) => k !== i) }); }}><X className="size-3.5" /></Button>
                    <ChevronDown className="size-4 text-muted group-open:rotate-180 transition" />
                  </span>
                </summary>
                <div className="border-t border-line p-3">
                  <SchemaForm schema={proto?.server_params_schema} value={r.params}
                    onChange={(params) => update({ ...device, roles: device.roles.map((x, k) => (k === i ? { ...x, params } : x)) })} />
                </div>
              </details>
            );
          })}
        </div>
      </div>
      {device.tags.length > 0 && (
        <details className="rounded-lg border border-line">
          <summary className="cursor-pointer px-3 py-2 text-sm font-medium">Process values ({device.tags.length})</summary>
          <div className="border-t border-line p-2 text-xs space-y-1">
            {device.tags.map((t) => (
              <div key={t.name} className="flex justify-between gap-2"><span>{t.name} <span className="text-muted">{t.unit}</span></span><span className="text-muted">{t.generator.type}</span></div>
            ))}
            <p className="text-muted pt-1">Edit values and generators in the device profile (Library).</p>
          </div>
        </details>
      )}
      <Field label="Notes"><Textarea rows={2} value={device.notes ?? ""} onChange={(e) => update({ ...device, notes: e.target.value })} /></Field>
    </div>
  );
}

// ------------------------------------------------------------------------------------------- connection inspector
function ConnectionInspector({ conn, update, remove, spec, protocols, issues }: {
  conn: ConnectionSpec; update: (c: ConnectionSpec) => void; remove: () => void; spec: ScenarioSpec; protocols: ProtocolT[]; issues: Issue[];
}) {
  const proto = protocols.find((p) => p.name === conn.protocol);
  const src = spec.devices.find((d) => d.id === conn.source);
  const dst = spec.devices.find((d) => d.id === conn.target);
  const pat = conn.pattern;
  const setPat = (p: Partial<TrafficPattern>) => update({ ...conn, pattern: { ...pat, ...p }, preset: null });
  const categories = Array.from(new Set(pat.operations.map((o) => proto?.operations.find((x) => x.name === o.op)?.category).filter(Boolean))) as string[];
  const expect: Expectation | null = conn.expect ?? null;
  const setExpect = (e: Partial<Expectation> | null) => update({ ...conn, expect: e === null ? null : { outcome: "allow", per_category: {}, assertions: [], evidence: [], ...expect, ...e } });
  const [newOp, setNewOp] = useState("");
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div className="text-sm"><b>{src?.name}</b> <span className="text-muted">to</span> <b>{dst?.name}</b></div>
        <Button size="icon" variant="ghost" onClick={remove} aria-label="Delete connection"><Trash2 className="size-4 text-red-600" /></Button>
      </div>
      {issues.map((i, k) => <div key={k} className={cn("rounded-lg px-3 py-2 text-xs", i.level === "error" ? "bg-red-500/10 text-red-700 dark:text-red-300" : "bg-amber-500/12 text-amber-800 dark:text-amber-300")}>{i.message}</div>)}
      <Switch checked={conn.enabled} onChange={(v) => update({ ...conn, enabled: v })} label="Enabled" />
      <Field label="Name"><Input value={conn.name} placeholder={`${src?.name} -> ${dst?.name}`} onChange={(e) => update({ ...conn, name: e.target.value })} /></Field>
      <Field label="Protocol"><div className="text-sm font-medium">{proto?.display_name ?? conn.protocol}</div></Field>
      {proto && proto.presets.length > 0 && (
        <Field label="Pattern preset">
          <Select value={conn.preset ?? ""} placeholder="Custom" onChange={(k) => { const p = proto.presets.find((x) => x.key === k); if (p) update({ ...conn, preset: k, pattern: { ...DEFAULT_PATTERN, ...p.pattern } }); }}
            options={proto.presets.map((p) => ({ value: p.key, label: p.name }))} />
        </Field>
      )}

      <div className="rounded-xl border border-line p-3 space-y-3">
        <div className="text-sm font-medium">Timing</div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Type"><Select value={pat.type} onChange={(v) => setPat({ type: v as TrafficPattern["type"] })}
            options={[{ value: "cyclic", label: "Cyclic" }, { value: "poisson", label: "Random (Poisson)" }, { value: "burst", label: "Bursts" }, { value: "once", label: "Once" }]} /></Field>
          {pat.type === "poisson"
            ? <Field label="Events per minute"><Input type="number" value={pat.rate_per_min} onChange={(e) => setPat({ rate_per_min: Number(e.target.value) })} /></Field>
            : <Field label="Interval (ms)"><Input type="number" value={pat.interval_ms} onChange={(e) => setPat({ interval_ms: Number(e.target.value) })} /></Field>}
          {pat.type === "cyclic" && <Field label="Jitter (ms)"><Input type="number" value={pat.jitter_ms} onChange={(e) => setPat({ jitter_ms: Number(e.target.value) })} /></Field>}
          {pat.type === "burst" && <Field label="Burst size"><Input type="number" value={pat.burst_size} onChange={(e) => setPat({ burst_size: Number(e.target.value) })} /></Field>}
          <Field label="Timeout (ms)"><Input type="number" value={pat.timeout_ms} onChange={(e) => setPat({ timeout_ms: Number(e.target.value) })} /></Field>
          <Field label="Operation order"><Select value={pat.order} onChange={(v) => setPat({ order: v as "sequence" | "random" })}
            options={[{ value: "sequence", label: "All, in sequence" }, { value: "random", label: "One at random (weighted)" }]} /></Field>
        </div>
        <Switch checked={pat.reconnect_each} onChange={(v) => setPat({ reconnect_each: v })} label="New connection for every request" />
      </div>

      <div className="rounded-xl border border-line p-3 space-y-2">
        <div className="text-sm font-medium">Operations</div>
        {pat.operations.map((o, i) => {
          const spec_ = proto?.operations.find((x) => x.name === o.op);
          return (
            <details key={i} className="group rounded-lg border border-line">
              <summary className="flex cursor-pointer items-center justify-between gap-2 px-2.5 py-1.5 text-sm">
                <span className="truncate">{spec_?.description ?? o.op}</span>
                <span className="flex items-center gap-1 shrink-0">
                  <Badge tone={spec_?.dangerous ? "red" : "neutral"}>{CATEGORY_LABEL[spec_?.category ?? ""] ?? spec_?.category}</Badge>
                  <Button size="icon" variant="ghost" onClick={(e) => { e.preventDefault(); setPat({ operations: pat.operations.filter((_, k) => k !== i) }); }}><X className="size-3.5" /></Button>
                </span>
              </summary>
              <div className="border-t border-line p-2.5 space-y-2">
                <SchemaForm schema={spec_?.params_schema} value={o.params} onChange={(params) => setPat({ operations: pat.operations.map((x, k) => (k === i ? { ...x, params } : x)) })} />
                {pat.order === "random" && <Field label="Weight"><Input type="number" value={o.weight ?? 1} onChange={(e) => setPat({ operations: pat.operations.map((x, k) => (k === i ? { ...x, weight: Number(e.target.value) } : x)) })} /></Field>}
              </div>
            </details>
          );
        })}
        <div className="flex gap-1">
          <Select className="h-8 text-xs" value={newOp} onChange={setNewOp} placeholder="Add operation"
            options={(proto?.operations ?? []).map((o) => ({ value: o.name, label: `${o.description}${o.dangerous ? " (dangerous)" : ""}` }))} />
          <Button size="sm" disabled={!newOp} onClick={() => { setPat({ operations: [...pat.operations, { op: newOp, params: {} } as OperationStep] }); setNewOp(""); }}><Plus className="size-3.5" /></Button>
        </div>
      </div>

      <div className="rounded-xl border border-line p-3 space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-sm font-medium">Expected result <HelpTip>After the run, otgen compares what really happened with this expectation and marks the connection pass or fail.</HelpTip></span>
          <Switch checked={!!expect} onChange={(v) => setExpect(v ? { outcome: "allow" } : null)} />
        </div>
        {expect && (
          <>
            <Field label="Overall"><Select value={expect.outcome} onChange={(v) => setExpect({ outcome: v })}
              options={["allow", "block", "block_drop", "block_reject", "modify", "any"].map((o) => ({ value: o, label: OUTCOME_LABEL[o] ?? o }))} /></Field>
            {categories.length > 1 && (
              <div className="space-y-2">
                <div className="text-xs text-muted">Per operation type (e.g. allow reads, block writes):</div>
                {categories.map((c) => (
                  <div key={c} className="flex items-center justify-between gap-2 text-sm">
                    <span>{CATEGORY_LABEL[c] ?? c}</span>
                    <Select className="h-8 w-40 text-xs" value={expect.per_category[c] ?? ""} placeholder="Same as overall"
                      onChange={(v) => { const pc = { ...expect.per_category }; if (v) pc[c] = v; else delete pc[c]; setExpect({ per_category: pc }); }}
                      options={["allow", "block", "block_drop", "block_reject"].map((o) => ({ value: o, label: OUTCOME_LABEL[o] }))} />
                  </div>
                ))}
              </div>
            )}
            <div className="space-y-2">
              <div className="text-xs text-muted">Measurement limits</div>
              {expect.assertions.map((a, i) => (
                <div key={i} className="flex gap-1">
                  <Select className="h-8 text-xs" value={a.metric} onChange={(v) => setExpect({ assertions: expect.assertions.map((x, k) => (k === i ? { ...x, metric: v } : x)) })}
                    options={[["success_rate", "Success rate"], ["latency_avg_ms", "Avg latency (ms)"], ["latency_p95_ms", "p95 latency (ms)"], ["latency_max_ms", "Max latency (ms)"], ["requests", "Requests"]].map(([v, l]) => ({ value: v, label: l }))} />
                  <Select className="h-8 w-16 text-xs" value={a.op} onChange={(v) => setExpect({ assertions: expect.assertions.map((x, k) => (k === i ? { ...x, op: v } : x)) })}
                    options={["<", "<=", ">", ">="].map((o) => ({ value: o, label: o }))} />
                  <Input className="h-8 w-20 text-xs" type="number" value={a.value} onChange={(e) => setExpect({ assertions: expect.assertions.map((x, k) => (k === i ? { ...x, value: Number(e.target.value) } : x)) })} />
                  <Button size="icon" variant="ghost" onClick={() => setExpect({ assertions: expect.assertions.filter((_, k) => k !== i) })}><X className="size-3.5" /></Button>
                </div>
              ))}
              <Button size="sm" variant="ghost" onClick={() => setExpect({ assertions: [...expect.assertions, { metric: "latency_p95_ms", op: "<", value: 20 }] })}><Plus className="size-3.5" />Add limit</Button>
            </div>
          </>
        )}
      </div>

      <details className="rounded-xl border border-line">
        <summary className="cursor-pointer px-3 py-2 text-sm font-medium">Advanced</summary>
        <div className="border-t border-line p-3 grid grid-cols-2 gap-3">
          <Field label="Target port" hint={`default: ${proto?.default_port ?? "-"}`}><Input type="number" value={conn.target_port ?? ""} onChange={(e) => update({ ...conn, target_port: e.target.value ? Number(e.target.value) : null })} /></Field>
          <Field label={<>Target address <HelpTip>Use when the client must connect to a NAT address (e.g. a FortiGate VIP) instead of the device's own IP.</HelpTip></>}>
            <Input className="mono" value={conn.target_address_override ?? ""} placeholder="device IP" onChange={(e) => update({ ...conn, target_address_override: e.target.value || null })} />
          </Field>
          <Field label="Start delay (ms)"><Input type="number" value={pat.start_delay_ms} onChange={(e) => setPat({ start_delay_ms: Number(e.target.value) })} /></Field>
        </div>
      </details>
    </div>
  );
}

// ------------------------------------------------------------------------------------------- scenario settings
function ScenarioInspector({ scenario, spec, setSpec, setMeta, issues, connections }: {
  scenario: Scenario; spec: ScenarioSpec; setSpec: (s: ScenarioSpec) => void; setMeta: (m: { name?: string; description?: string }) => void;
  issues: Issue[]; connections: ConnectionSpec[];
}) {
  return (
    <div className="space-y-5">
      <Field label="Description"><Textarea rows={3} value={scenario.description} onChange={(e) => setMeta({ description: e.target.value })} /></Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Duration (s)" hint="empty = until stopped"><Input type="number" value={spec.duration_s ?? ""} onChange={(e) => setSpec({ ...spec, duration_s: e.target.value ? Number(e.target.value) : null })} /></Field>
        <Field label={<>Warm-up (s) <HelpTip>Traffic in the first seconds is not counted in the results.</HelpTip></>}><Input type="number" value={spec.warmup_s} onChange={(e) => setSpec({ ...spec, warmup_s: Number(e.target.value) })} /></Field>
        <Field label={<>Random seed <HelpTip>Set a seed to reproduce exactly the same sequence of requests.</HelpTip></>}><Input type="number" value={spec.seed ?? ""} placeholder="random" onChange={(e) => setSpec({ ...spec, seed: e.target.value ? Number(e.target.value) : null })} /></Field>
      </div>
      <div className="rounded-xl border border-line p-3 space-y-2">
        <div className="flex items-center justify-between"><span className="text-sm font-medium">Phases <HelpTip>Optional timeline, e.g. normal operation, then a maintenance window where only some connections are active.</HelpTip></span>
          <Button size="sm" variant="ghost" onClick={() => setSpec({ ...spec, phases: [...spec.phases, { name: `Phase ${spec.phases.length + 1}`, duration_s: 60, connections: null }] })}><Plus className="size-3.5" />Phase</Button></div>
        {spec.phases.map((ph, i) => (
          <div key={i} className="rounded-lg border border-line p-2 space-y-2">
            <div className="flex gap-1">
              <Input className="h-8" value={ph.name} onChange={(e) => setSpec({ ...spec, phases: spec.phases.map((x, k) => (k === i ? { ...x, name: e.target.value } : x)) })} />
              <Input className="h-8 w-24" type="number" value={ph.duration_s} onChange={(e) => setSpec({ ...spec, phases: spec.phases.map((x, k) => (k === i ? { ...x, duration_s: Number(e.target.value) } : x)) })} />
              <Button size="icon" variant="ghost" onClick={() => setSpec({ ...spec, phases: spec.phases.filter((_, k) => k !== i) })}><X className="size-3.5" /></Button>
            </div>
            <div className="flex flex-wrap gap-1">
              {connections.map((c) => {
                const active = ph.connections === null || ph.connections.includes(c.id);
                return (
                  <button key={c.id} onClick={() => {
                    const cur = ph.connections ?? connections.map((x) => x.id);
                    const next = active ? cur.filter((x) => x !== c.id) : [...cur, c.id];
                    setSpec({ ...spec, phases: spec.phases.map((x, k) => (k === i ? { ...x, connections: next.length === connections.length ? null : next } : x)) });
                  }} className={cn("rounded-md border px-1.5 py-0.5 text-[11px] cursor-pointer", active ? "border-brand-500/50 bg-brand-500/10" : "border-line text-muted line-through")}>
                    {c.name || `${c.protocol} ${c.id.slice(0, 4)}`}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>
      <div>
        <div className="text-sm font-medium mb-2">Check</div>
        {issues.length === 0 ? <div className="flex items-center gap-2 text-sm text-emerald-600"><Check className="size-4" />Ready to start</div> : (
          <div className="space-y-1.5">{issues.map((i, k) => (
            <div key={k} className={cn("flex gap-2 rounded-lg px-2.5 py-1.5 text-xs", i.level === "error" ? "bg-red-500/10 text-red-700 dark:text-red-300" : i.level === "warning" ? "bg-amber-500/12 text-amber-800 dark:text-amber-300" : "bg-sky-500/10")}>
              {i.level === "error" ? <CircleAlert className="size-3.5 shrink-0 mt-px" /> : <AlertTriangle className="size-3.5 shrink-0 mt-px" />}{i.message}
            </div>
          ))}</div>
        )}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------- page
export function ScenarioEditorPage() {
  const { id } = useParams();
  const { data: scenario, isLoading } = useQuery({ queryKey: ["scenario", id], queryFn: () => get<Scenario>(`/scenarios/${id}`), staleTime: Infinity });
  const { data: profiles = [] } = useQuery({ queryKey: ["profiles"], queryFn: () => get<Profile[]>("/profiles") });
  const { data: protocols = [] } = useQuery({ queryKey: ["protocols"], queryFn: () => get<ProtocolT[]>("/protocols"), staleTime: Infinity });
  const { data: segments = [] } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments") });
  const { data: zones = [] } = useQuery({ queryKey: ["zones"], queryFn: () => get<Zone[]>("/zones") });
  const { data: nodes = [] } = useQuery({ queryKey: ["nodes"], queryFn: () => get<NodeT[]>("/nodes") });
  const [spec, setSpecState] = useState<ScenarioSpec | null>(null);
  const [meta, setMetaState] = useState<{ name: string; description: string } | null>(null);
  const [selected, setSelected] = useState<Sel>(null);
  const [pair, setPair] = useState<{ source: string; target: string } | null>(null);
  const [saveState, setSaveState] = useState<"saved" | "dirty" | "saving" | "error">("saved");
  const [validation, setValidation] = useState<{ ok: boolean; issues: Issue[]; placement: Record<string, any> } | null>(null);
  const [panel, setPanel] = useState<"inspect" | "devices">("inspect");
  const [versions, setVersions] = useState(false);
  const [bulk, setBulk] = useState(false);
  const [duration, setDuration] = useState<string>("");
  const timer = useRef<number>(0);
  const start = useStartRun();

  useEffect(() => {
    if (scenario?.spec && !spec) {
      setSpecState(scenario.spec);
      setMetaState({ name: scenario.name, description: scenario.description });
    }
  }, [scenario]); // eslint-disable-line

  const save = useCallback(async (s: ScenarioSpec, m: { name: string; description: string }) => {
    setSaveState("saving");
    try {
      const res = await put<Scenario>(`/scenarios/${id}`, { name: m.name, description: m.description, spec: s });
      queryClient.setQueryData(["scenario", id], (old: Scenario | undefined) => old && { ...old, version: res.version, updated_at: res.updated_at });
      queryClient.invalidateQueries({ queryKey: ["scenarios"] });
      setSaveState("saved");
    } catch (e) {
      setSaveState("error");
      toast.error((e as Error).message);
    }
  }, [id]);

  const schedule = (s: ScenarioSpec, m: { name: string; description: string }) => {
    setSaveState("dirty");
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => save(s, m), 700);
  };
  const setSpec = (s: ScenarioSpec) => { setSpecState(s); schedule(s, meta!); };
  const setMeta = (m: Partial<{ name: string; description: string }>) => { const next = { ...meta!, ...m }; setMetaState(next); schedule(spec!, next); };

  useEffect(() => {
    if (!spec) return;
    const t = window.setTimeout(async () => {
      try { setValidation(await post("/scenarios/validate", { spec })); } catch { /* ignore */ }
    }, 400);
    return () => window.clearTimeout(t);
  }, [spec, segments, nodes]);

  if (isLoading || !spec || !meta || !scenario) return <PageLoader />;

  const issues = validation?.issues ?? [];
  const errors = issues.filter((i) => i.level === "error").length;
  const selDevice = selected?.kind === "device" ? spec.devices.find((d) => d.id === selected.id) : undefined;
  const selConn = selected?.kind === "connection" ? spec.connections.find((c) => c.id === selected.id) : undefined;
  const lastSegment = spec.devices.at(-1)?.segment_id ?? segments[0]?.id ?? null;

  const addDevice = (profileId: string, x?: number, y?: number) => {
    const p = profiles.find((pp) => pp.id === profileId);
    const base = profileId === "__external" ? "External" : (p?.name.split(" ").slice(-1)[0] ?? "Device");
    let n = 1;
    while (spec.devices.some((d) => d.name === `${base}-${n}`)) n++;
    const pos = x !== undefined ? { x, y: y! } : { x: 120 + (spec.devices.length % 4) * 230, y: 80 + Math.floor(spec.devices.length / 4) * 150 };
    const device: DeviceSpec = {
      id: shortId(), name: `${base}-${n}`, profile: p?.id ?? null, segment_id: profileId === "__external" ? null : lastSegment,
      external: profileId === "__external", roles: structuredClone(p?.spec.roles ?? []), tags: structuredClone(p?.spec.tags ?? []), position: pos,
    };
    setSpec({ ...spec, devices: [...spec.devices, device] });
    setSelected({ kind: "device", id: device.id });
    setPanel("inspect");
  };

  const saveIcon = { saved: <Cloud className="size-4" />, dirty: <Cloud className="size-4 opacity-50" />, saving: <Loader2 className="size-4 animate-spin" />, error: <CircleAlert className="size-4 text-red-600" /> }[saveState];

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b border-line bg-panel px-4 py-2.5">
        <Link to="/scenarios"><Button size="icon" variant="ghost" aria-label="Back"><ArrowLeft className="size-4" /></Button></Link>
        <input value={meta.name} onChange={(e) => setMeta({ name: e.target.value })} className="min-w-0 flex-1 max-w-md bg-transparent text-base font-semibold outline-none rounded-md px-1 hover:bg-panel-2 focus:bg-panel-2" />
        <span className="flex items-center gap-1.5 text-xs text-muted" title={saveState}>{saveIcon}{saveState === "saved" ? `Saved - v${scenario.version}` : saveState === "saving" ? "Saving..." : saveState === "error" ? "Not saved" : "Unsaved changes"}</span>
        <div className="ml-auto flex items-center gap-2">
          {errors > 0 ? <Badge tone="red"><CircleAlert className="size-3" />{errors} to fix</Badge> : validation ? <Badge tone="green"><Check className="size-3" />Ready</Badge> : null}
          <Menu trigger={<Button size="icon" variant="outline" aria-label="More"><MoreHorizontal className="size-4" /></Button>} items={[
            { label: "Add many devices...", icon: <CopyPlus className="size-4" />, onSelect: () => setBulk(true) },
            { label: "Version history", icon: <History className="size-4" />, onSelect: () => setVersions(true) },
            { label: "Apply policy expectations", icon: <ShieldCheck className="size-4" />, onSelect: async () => {
              try { await save(spec, meta); const r = await post<any>(`/scenarios/${id}/apply-policy`, { source: "otgen" }); toast.success(`Expectations set for ${r.changes.length} connections.`); reload(); } catch (e) { toast.error((e as Error).message); }
            } },
            { label: "Apply FortiGate policy", icon: <ShieldCheck className="size-4" />, onSelect: async () => {
              try { await save(spec, meta); const r = await post<any>(`/scenarios/${id}/apply-policy`, { source: "fortigate" }); toast.success(`FortiGate policy applied to ${r.changes.length} connections.`); reload(); } catch (e) { toast.error((e as Error).message); }
            } },
          ]} />
          <Select className="w-36" value={duration} onChange={setDuration} placeholder={spec.duration_s ? `${spec.duration_s} s` : "Until stopped"}
            options={[["60", "1 minute"], ["300", "5 minutes"], ["900", "15 minutes"], ["3600", "1 hour"], ["28800", "8 hours"]].map(([v, l]) => ({ value: v, label: l }))} />
          <Button variant="primary" disabled={errors > 0 || saveState === "saving"} loading={start.isPending}
            onClick={async () => { if (saveState !== "saved") await save(spec, meta); start.mutate({ scenario_id: id!, duration_s: duration ? Number(duration) : undefined }); }}>
            <Play className="size-4" />Start
          </Button>
        </div>
      </div>
      <div className="flex min-h-0 flex-1">
        <aside className="hidden w-60 shrink-0 border-r border-line bg-panel md:block"><Palette profiles={profiles} onAdd={(pid) => addDevice(pid)} /></aside>
        <div className="relative min-w-0 flex-1">
          {spec.devices.length === 0 && (
            <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center">
              <div className="rounded-2xl border border-dashed border-line bg-panel/80 px-8 py-6 text-center backdrop-blur">
                <div className="font-medium">Drag devices from the left onto the canvas</div>
                <div className="text-sm text-muted mt-1">Then connect them by dragging from the right edge of one device to another.</div>
              </div>
            </div>
          )}
          <ReactFlowProvider>
            <Topology devices={spec.devices} connections={spec.connections} profiles={profiles} segments={segments} zones={zones}
              protocols={protocols} placement={validation?.placement} issues={issues} selected={selected} editable
              onSelect={(s) => { setSelected(s); setPanel("inspect"); }}
              onMove={(did, x, y) => setSpec({ ...spec, devices: spec.devices.map((d) => (d.id === did ? { ...d, position: { x, y } } : d)) })}
              onConnect={(source, target) => setPair({ source, target })}
              onDropProfile={(pid, x, y) => addDevice(pid, x, y)} />
          </ReactFlowProvider>
        </div>
        <aside className="w-[360px] shrink-0 border-l border-line bg-panel flex flex-col max-lg:hidden">
          <div className="px-4 pt-3"><Tabs value={panel} onValueChange={(v) => setPanel(v as "inspect")} tabs={[
            { value: "inspect", label: selDevice ? "Device" : selConn ? "Connection" : <span className="flex items-center gap-1"><Settings2 className="size-3.5" />Scenario</span> },
            { value: "devices", label: "All devices", count: spec.devices.length },
          ]} /></div>
          <div className="flex-1 overflow-y-auto p-4">
            {panel === "devices" ? (
              <Table>
                <thead><tr><th>Device</th><th>IP</th></tr></thead>
                <tbody>{spec.devices.map((d) => (
                  <tr key={d.id} className="cursor-pointer" onClick={() => { setSelected({ kind: "device", id: d.id }); setPanel("inspect"); }}>
                    <td className="font-medium">{d.name}</td><td className="mono text-xs">{d.ip ?? validation?.placement?.[d.id]?.ip ?? "auto"}</td>
                  </tr>))}</tbody>
              </Table>
            ) : selDevice ? (
              <DeviceInspector device={selDevice} segments={segments} nodes={nodes} protocols={protocols} profiles={profiles}
                placement={validation?.placement?.[selDevice.id]} issues={issues.filter((i) => i.device_id === selDevice.id)}
                update={(d) => setSpec({ ...spec, devices: spec.devices.map((x) => (x.id === d.id ? d : x)) })}
                remove={() => { setSpec({ ...spec, devices: spec.devices.filter((x) => x.id !== selDevice.id), connections: spec.connections.filter((c) => c.source !== selDevice.id && c.target !== selDevice.id) }); setSelected(null); }} />
            ) : selConn ? (
              <ConnectionInspector conn={selConn} spec={spec} protocols={protocols} issues={issues.filter((i) => i.connection_id === selConn.id)}
                update={(c) => setSpec({ ...spec, connections: spec.connections.map((x) => (x.id === c.id ? c : x)) })}
                remove={() => { setSpec({ ...spec, connections: spec.connections.filter((x) => x.id !== selConn.id) }); setSelected(null); }} />
            ) : (
              <ScenarioInspector scenario={{ ...scenario, ...meta }} spec={spec} setSpec={setSpec} setMeta={setMeta}
                issues={issues.filter((i) => !i.device_id && !i.connection_id).concat(issues.filter((i) => i.device_id || i.connection_id))} connections={spec.connections} />
            )}
          </div>
        </aside>
      </div>
      <ConnectDialog pair={pair} spec={spec} protocols={protocols} onClose={() => setPair(null)}
        onCreate={(c) => { setSpec({ ...spec, connections: [...spec.connections, c] }); setPair(null); setSelected({ kind: "connection", id: c.id }); setPanel("inspect"); }} />
      <VersionsDialog id={id!} open={versions} onOpenChange={setVersions} onRestored={reload} />
      <BulkDialog open={bulk} onOpenChange={setBulk} profiles={profiles} segments={segments} onAdd={(pid, count, prefix, seg) => {
        const p = profiles.find((x) => x.id === pid)!;
        const baseY = Math.max(0, ...spec.devices.map((d) => d.position.y)) + 150;
        const added: DeviceSpec[] = Array.from({ length: count }, (_, i) => ({
          id: shortId(), name: `${prefix}${i + 1}`, profile: pid, segment_id: seg || null, roles: structuredClone(p.spec.roles), tags: structuredClone(p.spec.tags),
          position: { x: 80 + (i % 8) * 210, y: baseY + Math.floor(i / 8) * 130 },
        }));
        setSpec({ ...spec, devices: [...spec.devices, ...added] });
        setBulk(false);
      }} />
    </div>
  );

  async function reload() {
    const fresh = await get<Scenario>(`/scenarios/${id}`);
    queryClient.setQueryData(["scenario", id], fresh);
    setSpecState(fresh.spec!);
  }
}

function VersionsDialog({ id, open, onOpenChange, onRestored }: { id: string; open: boolean; onOpenChange: (o: boolean) => void; onRestored: () => void }) {
  const { data } = useQuery({ queryKey: ["versions", id], queryFn: () => get<any[]>(`/scenarios/${id}/versions`), enabled: open });
  const restore = useMutation({ mutationFn: (v: number) => post(`/scenarios/${id}/restore/${v}`), onSuccess: () => { toast.success("Version restored."); onRestored(); onOpenChange(false); } });
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Version history" description="Every saved change creates a version. Restoring creates a new version, nothing is lost.">
      <div className="divide-y divide-line">{data?.map((v) => (
        <div key={v.version} className="flex items-center justify-between py-2 text-sm">
          <div><b>v{v.version}</b> <span className="text-muted">- {v.author} - {ago(v.created_at)} - {v.devices} devices, {v.connections} connections</span></div>
          <Button size="sm" variant="ghost" onClick={() => restore.mutate(v.version)}>Restore</Button>
        </div>))}</div>
    </Dialog>
  );
}

function BulkDialog({ open, onOpenChange, profiles, segments, onAdd }: {
  open: boolean; onOpenChange: (o: boolean) => void; profiles: Profile[]; segments: Segment[]; onAdd: (pid: string, count: number, prefix: string, seg: string) => void;
}) {
  const [pid, setPid] = useState("");
  const [count, setCount] = useState(10);
  const [prefix, setPrefix] = useState("IO-");
  const [seg, setSeg] = useState("");
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Add many devices" footer={<Button variant="primary" disabled={!pid} onClick={() => onAdd(pid, count, prefix, seg)}>Add {count} devices</Button>}>
      <div className="space-y-4">
        <Field label="Device type"><Select value={pid} onChange={setPid} placeholder="Choose" options={profiles.filter((p) => p.available).map((p) => ({ value: p.id, label: p.name }))} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Count"><Input type="number" min={1} max={500} value={count} onChange={(e) => setCount(Number(e.target.value))} /></Field>
          <Field label="Name prefix"><Input value={prefix} onChange={(e) => setPrefix(e.target.value)} /></Field>
        </div>
        <Field label="Segment"><Select value={seg} onChange={setSeg} placeholder="Choose" options={segments.map((s) => ({ value: s.id, label: s.name }))} /></Field>
      </div>
    </Dialog>
  );
}
