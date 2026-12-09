import { useMutation, useQuery } from "@tanstack/react-query";
import { BookOpen, CalendarClock, Copy, Download, Plug, Plus, Settings, Trash2, Upload, X } from "lucide-react";
import { HoverCard } from "radix-ui";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { SchemaForm } from "@/components/SchemaForm";
import { ICONS } from "@/components/Topology";
import {
  Badge, Button, Callout, Card, CardHeader, ConfirmDialog, Dialog, EmptyState, Field, Input, PageHeader, PageLoader, Select,
  Switch, Table, Tabs, Textarea,
} from "@/components/ui";
import { can, useMe } from "@/components/Layout";
import { FirewallPushDialog } from "./FirewallPush";
import { del, get, patch, post, put, queryClient } from "@/lib/api";
import type { GeneratorSpec, Profile, ProtocolT, Scenario, TagSpec } from "@/lib/types";
import { ago, fmtDate } from "@/lib/utils";

// ============================================================================================ Library
const GEN_TYPES = ["constant", "sine", "sawtooth", "square", "random_walk", "noise", "counter", "step_sequence", "linked"];

function ProfileDialog({ profile, open, onOpenChange, protocols }: { profile: Profile | null; open: boolean; onOpenChange: (o: boolean) => void; protocols: ProtocolT[] }) {
  const [p, setP] = useState<Profile | null>(null);
  const [isNew, setIsNew] = useState(false);
  useEffect(() => {
    if (open) {
      setIsNew(!profile?.id || !!profile?.builtin && false);
      setP(profile ? structuredClone(profile) : { id: "", name: "", vendor: "", category: "plc", icon: "cpu", description: "", builtin: false, available: true, spec: { roles: [], tags: [] } });
      setIsNew(!profile);
    }
  }, [open, profile]);
  const save = useMutation({
    mutationFn: () => (isNew ? post("/profiles", p) : put(`/profiles/${p!.id}`, p)),
    onSuccess: () => { toast.success("Profile saved."); queryClient.invalidateQueries({ queryKey: ["profiles"] }); onOpenChange(false); },
    onError: (e: Error) => toast.error(e.message),
  });
  if (!p) return null;
  const setTag = (i: number, t: Partial<TagSpec>) => setP({ ...p, spec: { ...p.spec, tags: p.spec.tags.map((x, k) => (k === i ? { ...x, ...t } : x)) } });
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={isNew ? "New device profile" : `Edit ${p.name}`} wide="xl"
      description="A profile is a reusable device type: its services, identity and process values."
      footer={<Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={!p.id || !p.name}>Save profile</Button>}>
      <div className="space-y-5">
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="ID" hint="lowercase, e.g. my-plc"><Input value={p.id} disabled={!isNew} onChange={(e) => setP({ ...p, id: e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "-") })} /></Field>
          <Field label="Name"><Input value={p.name} onChange={(e) => setP({ ...p, name: e.target.value })} /></Field>
          <Field label="Vendor" hint="Used for the MAC address prefix"><Input value={p.vendor} onChange={(e) => setP({ ...p, vendor: e.target.value })} /></Field>
          <Field label="Category"><Select value={p.category} onChange={(v) => setP({ ...p, category: v })} options={["plc", "io", "rtu", "building", "gateway", "hmi", "server", "workstation", "network", "test"].map((c) => ({ value: c, label: c }))} /></Field>
          <Field label="Icon"><Select value={p.icon} onChange={(v) => setP({ ...p, icon: v })} options={Object.keys(ICONS).map((c) => ({ value: c, label: c }))} /></Field>
          <Field label="Description"><Input value={p.description} onChange={(e) => setP({ ...p, description: e.target.value })} /></Field>
        </div>
        <div>
          <div className="flex items-center justify-between mb-2"><span className="text-sm font-medium">Services</span>
            <Select className="w-48 h-8 text-xs" value="" placeholder="Add service" onChange={(v) => v && setP({ ...p, spec: { ...p.spec, roles: [...p.spec.roles, { protocol: v, role: "server", params: {} }] } })}
              options={protocols.filter((x) => x.roles.includes("server")).map((x) => ({ value: x.name, label: x.display_name }))} /></div>
          <div className="space-y-2">{p.spec.roles.map((r, i) => (
            <div key={i} className="rounded-lg border border-line p-3">
              <div className="flex justify-between mb-2"><span className="text-sm font-medium">{protocols.find((x) => x.name === r.protocol)?.display_name ?? r.protocol} server</span>
                <Button size="icon" variant="ghost" onClick={() => setP({ ...p, spec: { ...p.spec, roles: p.spec.roles.filter((_, k) => k !== i) } })}><X className="size-4" /></Button></div>
              <SchemaForm schema={protocols.find((x) => x.name === r.protocol)?.server_params_schema} value={r.params}
                onChange={(params) => setP({ ...p, spec: { ...p.spec, roles: p.spec.roles.map((x, k) => (k === i ? { ...x, params } : x)) } })} />
            </div>))}</div>
        </div>
        <div>
          <div className="flex items-center justify-between mb-2"><span className="text-sm font-medium">Process values</span>
            <Button size="sm" onClick={() => setP({ ...p, spec: { ...p.spec, tags: [...p.spec.tags, { name: `Value${p.spec.tags.length + 1}`, type: "uint16", unit: "", writable: true, generator: { type: "sine", min: 0, max: 100, period_s: 60 }, addresses: {} }] } })}><Plus className="size-3.5" />Value</Button></div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs"><thead><tr className="text-muted text-left"><th className="p-1">Name</th><th className="p-1">Type</th><th className="p-1">Generator</th><th className="p-1">Min</th><th className="p-1">Max</th><th className="p-1">Period/step</th><th className="p-1">Addresses (protocol=address, ...)</th><th /></tr></thead>
              <tbody>{p.spec.tags.map((t, i) => (
                <tr key={i}>
                  <td className="p-1"><Input className="h-8 text-xs" value={t.name} onChange={(e) => setTag(i, { name: e.target.value })} /></td>
                  <td className="p-1"><Select className="h-8 text-xs w-24" value={t.type} onChange={(v) => setTag(i, { type: v })} options={["bool", "int16", "uint16", "int32", "float32"].map((x) => ({ value: x, label: x }))} /></td>
                  <td className="p-1"><Select className="h-8 text-xs w-32" value={t.generator.type} onChange={(v) => setTag(i, { generator: { ...t.generator, type: v } })} options={GEN_TYPES.map((x) => ({ value: x, label: x }))} /></td>
                  <td className="p-1"><Input className="h-8 text-xs w-16" type="number" value={t.generator.min ?? 0} onChange={(e) => setTag(i, { generator: { ...t.generator, min: Number(e.target.value) } })} /></td>
                  <td className="p-1"><Input className="h-8 text-xs w-16" type="number" value={t.generator.max ?? 100} onChange={(e) => setTag(i, { generator: { ...t.generator, max: Number(e.target.value) } })} /></td>
                  <td className="p-1"><Input className="h-8 text-xs w-16" type="number" value={t.generator.type === "random_walk" || t.generator.type === "counter" ? t.generator.step ?? 1 : t.generator.period_s ?? 60}
                    onChange={(e) => setTag(i, { generator: { ...t.generator, ...(t.generator.type === "random_walk" || t.generator.type === "counter" ? { step: Number(e.target.value) } : { period_s: Number(e.target.value) }) } })} /></td>
                  <td className="p-1"><Input className="h-8 text-xs mono min-w-72" defaultValue={Object.entries(t.addresses).map(([k, v]) => `${k}=${v}`).join(", ")}
                    onBlur={(e) => setTag(i, { addresses: Object.fromEntries(e.target.value.split(",").map((x) => x.trim()).filter((x) => x.includes("=")).map((x) => x.split("=").map((y) => y.trim()))) })} /></td>
                  <td><Button size="icon" variant="ghost" onClick={() => setP({ ...p, spec: { ...p.spec, tags: p.spec.tags.filter((_, k) => k !== i) } })}><X className="size-3.5" /></Button></td>
                </tr>))}</tbody></table>
          </div>
          <p className="text-xs text-muted mt-2">Address examples: modbus=hr:0 (holding register), modbus=coil:3, s7=DB1.DBD0, s7=MW100, opcua=Process.Temperature</p>
        </div>
      </div>
    </Dialog>
  );
}

function generatorText(g: GeneratorSpec): string {
  const n = (x: number | undefined, d: number) => String(x ?? d);
  switch (g.type) {
    case "constant": return `constant ${n(g.value, 0)}`;
    case "sine": case "sawtooth": case "square": return `${g.type} ${n(g.min, 0)}..${n(g.max, 100)}, ${n(g.period_s, 60)} s`;
    case "random_walk": return `random walk ${n(g.min, 0)}..${n(g.max, 100)}, step ${n(g.step, 1)}`;
    case "noise": return `noise around ${n(g.value, 0)} (sd ${n(g.stddev, 1)})`;
    case "counter": return `counter ${n(g.min, 0)}..${n(g.max, 100)}, +${n(g.step, 1)}`;
    case "step_sequence": return `steps ${(g.sequence ?? []).join(", ") || "-"} every ${n(g.dwell_s, 10)} s`;
    default: return g.type;
  }
}

/** "N values" badge of a device profile - hover (or focus) it to see the process values without opening the editor. */
function ValuesHover({ tags }: { tags: TagSpec[] }) {
  return (
    <HoverCard.Root openDelay={150} closeDelay={100}>
      <HoverCard.Trigger asChild>
        <button type="button" className="rounded-md focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 cursor-help">
          <Badge className="underline decoration-dotted underline-offset-2">{tags.length} values</Badge>
        </button>
      </HoverCard.Trigger>
      <HoverCard.Portal>
        <HoverCard.Content side="bottom" align="start" sideOffset={6} collisionPadding={12}
          className="z-[60] flex flex-col w-[28rem] max-w-[calc(100vw-24px)] max-h-[min(26rem,var(--radix-hover-card-content-available-height))] rounded-lg border border-line bg-panel p-3 shadow-xl text-xs">
          <div className="font-medium text-sm mb-1">Process values</div>
          <div className="min-h-0 overflow-y-auto divide-y divide-line">
            {tags.map((t) => (
              <div key={t.name} className="py-1.5">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-medium">{t.name}{t.unit ? <span className="text-muted font-normal"> [{t.unit}]</span> : null}</span>
                  <span className="mono text-muted whitespace-nowrap">{t.type} - {t.writable === false ? "read only" : "read/write"}</span>
                </div>
                <div className="text-muted">{generatorText(t.generator)}</div>
                {Object.keys(t.addresses).length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">{Object.entries(t.addresses).map(([k, v]) => (
                    <span key={k} className="mono text-[11px] rounded bg-panel-2 px-1.5 py-px"><span className="text-muted">{k}</span> {v}</span>))}</div>
                )}
              </div>))}
          </div>
        </HoverCard.Content>
      </HoverCard.Portal>
    </HoverCard.Root>
  );
}

export function LibraryPage() {
  const { data: profiles = [], isLoading } = useQuery({ queryKey: ["profiles"], queryFn: () => get<Profile[]>("/profiles") });
  const { data: protocols = [] } = useQuery({ queryKey: ["protocols"], queryFn: () => get<ProtocolT[]>("/protocols"), staleTime: Infinity });
  const [editing, setEditing] = useState<Profile | null | undefined>(undefined);
  const [tab, setTab] = useState("profiles");
  if (isLoading) return <PageLoader />;
  return (
    <div className="p-6 max-w-7xl mx-auto space-y-5">
      <PageHeader title="Library" description="Device profiles and supported protocols." icon={<BookOpen className="size-5" />}
        actions={tab === "profiles" && <Button variant="primary" onClick={() => setEditing(null)}><Plus className="size-4" />New profile</Button>} />
      <Tabs value={tab} onValueChange={setTab} tabs={[{ value: "profiles", label: "Device profiles", count: profiles.length }, { value: "replay", label: "PCAP replay" }, { value: "protocols", label: "Protocols", count: protocols.length }]} />
      {tab === "profiles" ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {profiles.map((p) => {
            const Icon = ICONS[p.icon] ?? ICONS.box;
            return (
              <Card key={p.id} className="p-4 flex flex-col">
                <div className="flex items-start gap-3">
                  <div className="flex size-10 items-center justify-center rounded-xl bg-panel-2"><Icon className="size-5 text-muted" /></div>
                  <div className="min-w-0 flex-1"><div className="font-semibold truncate">{p.name}</div><div className="text-xs text-muted">{p.vendor || "Generic"} - {p.category}</div></div>
                  {p.builtin ? <Badge>built-in</Badge> : <Badge tone="brand">custom</Badge>}
                </div>
                <p className="text-sm text-muted mt-2 flex-1">{p.description}</p>
                <div className="mt-3 flex flex-wrap gap-1">{p.spec.roles.map((r) => <Badge key={r.protocol} tone="brand">{r.protocol}</Badge>)}{p.spec.tags.length > 0 && <ValuesHover tags={p.spec.tags} />}{!p.available && <Badge tone="amber">plugin missing</Badge>}</div>
                <div className="mt-3 flex gap-2">
                  <Button size="sm" className="flex-1" onClick={() => setEditing(p)}>Edit</Button>
                  <Button size="sm" variant="ghost" onClick={() => setEditing({ ...structuredClone(p), id: `${p.id}-copy`, name: `${p.name} (copy)`, builtin: false } as Profile & { __new?: boolean })} title="Duplicate"><Copy className="size-4" /></Button>
                  {!p.builtin && <Button size="sm" variant="ghost" onClick={async () => { await del(`/profiles/${p.id}`); queryClient.invalidateQueries({ queryKey: ["profiles"] }); }}><Trash2 className="size-4" /></Button>}
                </div>
              </Card>
            );
          })}
        </div>
      ) : tab === "replay" ? <ReplayLibrary /> : (
        <div className="grid gap-4 md:grid-cols-2">
          {protocols.map((p) => (
            <Card key={p.name} className="p-4">
              <div className="flex items-center justify-between"><div className="font-semibold">{p.display_name}</div><div className="flex gap-1">{p.default_port && <Badge>{p.transport.toUpperCase()} {p.default_port}</Badge>}{p.requires_raw && <Badge tone="amber">needs raw sockets</Badge>}</div></div>
              <p className="text-sm text-muted mt-1">{p.description}</p>
              <div className="mt-3 flex flex-wrap gap-1">{p.operations.map((o) => <Badge key={o.name} tone={o.dangerous ? "red" : "neutral"}>{o.name}</Badge>)}</div>
            </Card>
          ))}
        </div>
      )}
      <ProfileDialog profile={editing ?? null} open={editing !== undefined} onOpenChange={(o) => !o && setEditing(undefined)} protocols={protocols} />
    </div>
  );
}

// ============================================================================================ PCAP replay
function ReplayLibrary() {
  const file = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [naming, setNaming] = useState<{ pcap: string; index: number; name: string } | null>(null);
  const { data: pcaps = [] } = useQuery({ queryKey: ["pcaps"], queryFn: () => get<any[]>("/library/pcaps") });
  const { data: detail } = useQuery({ queryKey: ["pcap", open], queryFn: () => get<any>(`/library/pcaps/${open}`), enabled: !!open });
  const upload = useMutation({
    mutationFn: async (f: File) => {
      const body = new FormData();
      body.append("file", f);
      const res = await fetch("/api/v1/library/pcaps", { method: "POST", body, credentials: "same-origin" });
      if (!res.ok) throw new Error((await res.json()).detail ?? "Upload failed");
      return res.json();
    },
    onSuccess: (r) => { toast.success(`Found ${r.conversations.length} TCP conversations.`); queryClient.invalidateQueries({ queryKey: ["pcaps"] }); setOpen(r.id); },
    onError: (e: Error) => toast.error(e.message),
  });
  const createProfile = useMutation({
    mutationFn: () => post<any>(`/library/pcaps/${naming!.pcap}/profile`, { index: naming!.index, name: naming!.name }),
    onSuccess: (r) => { toast.success(`Profile '${r.name}' created. Drag it into a scenario and connect a client with the 'PCAP replay' protocol.`); setNaming(null); queryClient.invalidateQueries({ queryKey: ["profiles"] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="space-y-4">
      <Callout tone="blue" title="Replay recorded traffic through your firewall">
        Upload a capture (e.g. TIA Portal talking S7comm-plus to a PLC, or an OPC DA session). otgen extracts each TCP conversation and re-plays it over
        real sockets - handshake, sessions and sequence numbers are genuine, so stateful firewalls and DPI see it like the original.
      </Callout>
      <div className="flex gap-2">
        <input ref={file} type="file" accept=".pcap,.pcapng,.cap" className="hidden" onChange={(e) => e.target.files?.[0] && upload.mutate(e.target.files[0])} />
        <Button variant="primary" onClick={() => file.current?.click()} loading={upload.isPending}><Upload className="size-4" />Upload capture</Button>
      </div>
      <Card>
        {!pcaps.length ? <EmptyState title="No captures in the library" description="Upload a pcap, or use 'Add to replay library' on a packet capture taken by otgen." /> : (
          <Table>
            <thead><tr><th>Capture</th><th>Conversations</th><th>Added</th><th /></tr></thead>
            <tbody>{pcaps.map((p) => (
              <tr key={p.id} className="cursor-pointer" onClick={() => setOpen(open === p.id ? null : p.id)}>
                <td className="font-medium">{p.name}</td><td>{p.conversations}</td><td className="text-muted">{ago(p.created_at)}</td>
                <td className="text-right"><Button size="icon" variant="ghost" onClick={async (e) => { e.stopPropagation(); await del(`/library/pcaps/${p.id}`); queryClient.invalidateQueries({ queryKey: ["pcaps"] }); }}><Trash2 className="size-4" /></Button></td>
              </tr>))}</tbody>
          </Table>
        )}
      </Card>
      {open && detail && (
        <Card>
          <CardHeader title={detail.name} description="TCP conversations found in this capture" />
          <Table>
            <thead><tr><th>Protocol</th><th>Client &rarr; Server</th><th>Exchanges</th><th>Bytes</th><th>Capture</th><th /></tr></thead>
            <tbody>{detail.conversations.map((c: any) => (
              <tr key={c.index}><td>{c.protocol}</td><td className="mono text-xs whitespace-nowrap">{c.client}<br />&rarr; {c.server}</td>
                <td>{c.exchange_count}</td><td>{c.bytes.toLocaleString()}</td>
                <td>{c.complete ? <Badge tone="green">complete</Badge> : <Badge tone="amber">mid-session</Badge>}</td>
                <td className="text-right"><Button size="sm" onClick={() => setNaming({ pcap: detail.id, index: c.index, name: `Replay ${c.protocol}` })}><Plus className="size-3.5" />Profile</Button></td></tr>
            ))}</tbody>
          </Table>
        </Card>
      )}
      <Dialog open={!!naming} onOpenChange={(o) => !o && setNaming(null)} title="Create replay profile"
        description="The profile acts as the server side of the conversation. Any device can replay the client side against it."
        footer={<Button variant="primary" onClick={() => createProfile.mutate()} loading={createProfile.isPending} disabled={!naming?.name}>Create</Button>}>
        {naming && <Field label="Profile name"><Input value={naming.name} onChange={(e) => setNaming({ ...naming, name: e.target.value })} autoFocus /></Field>}
      </Dialog>
    </div>
  );
}

// ============================================================================================ Schedules
const CRON_PRESETS = [["0 2 * * *", "Every night at 02:00"], ["0 * * * *", "Every hour"], ["*/15 * * * *", "Every 15 minutes"], ["0 6 * * 1-5", "Weekdays at 06:00"], ["0 0 * * 0", "Sundays at midnight"]];

export function SchedulesPage() {
  const { data = [], isLoading } = useQuery({ queryKey: ["schedules"], queryFn: () => get<any[]>("/schedules") });
  const { data: scenarios = [] } = useQuery({ queryKey: ["scenarios"], queryFn: () => get<Scenario[]>("/scenarios") });
  const [edit, setEdit] = useState<any | null>(null);
  const save = useMutation({
    mutationFn: (s: any) => (s.id ? put(`/schedules/${s.id}`, s) : post("/schedules", s)),
    onSuccess: () => { toast.success("Schedule saved."); setEdit(null); queryClient.invalidateQueries({ queryKey: ["schedules"] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  if (isLoading) return <PageLoader />;
  return (
    <div className="p-6 max-w-6xl mx-auto">
      <PageHeader title="Schedules" description="Run scenarios automatically - e.g. a nightly regression test of your firewall policy." icon={<CalendarClock className="size-5" />}
        actions={<Button variant="primary" onClick={() => setEdit({ name: "", scenario_id: scenarios[0]?.id ?? "", cron: "0 2 * * *", duration_s: 600, enabled: true })} disabled={!scenarios.length}><Plus className="size-4" />New schedule</Button>} />
      <Card>
        {!data.length ? <EmptyState icon={<CalendarClock className="size-5" />} title="No schedules" description="Combine with notifications (Settings) to get a message when a nightly test fails." /> : (
          <Table>
            <thead><tr><th>Name</th><th>Scenario</th><th>When</th><th>Duration</th><th>Next run</th><th>Last run</th><th>Enabled</th><th /></tr></thead>
            <tbody>{data.map((s) => (
              <tr key={s.id}>
                <td className="font-medium cursor-pointer" onClick={() => setEdit(s)}>{s.name}</td>
                <td>{scenarios.find((x) => x.id === s.scenario_id)?.name ?? "-"}</td>
                <td className="mono text-xs">{CRON_PRESETS.find(([c]) => c === s.cron)?.[1] ?? s.cron}</td>
                <td>{Math.round(s.duration_s / 60)} min</td>
                <td>{s.next_run_at ? fmtDate(s.next_run_at) : "-"}</td>
                <td>{s.last_run_id ? <Link className="text-brand-700 dark:text-brand-300" to={`/runs/${s.last_run_id}`}>{ago(s.last_run_at)}</Link> : "-"}</td>
                <td><Switch checked={s.enabled} onChange={(v) => save.mutate({ ...s, enabled: v })} /></td>
                <td><Button size="icon" variant="ghost" onClick={async () => { await del(`/schedules/${s.id}`); queryClient.invalidateQueries({ queryKey: ["schedules"] }); }}><Trash2 className="size-4" /></Button></td>
              </tr>))}</tbody>
          </Table>
        )}
      </Card>
      <Dialog open={!!edit} onOpenChange={(o) => !o && setEdit(null)} title={edit?.id ? "Edit schedule" : "New schedule"}
        footer={<Button variant="primary" onClick={() => save.mutate(edit)} loading={save.isPending} disabled={!edit?.name || !edit?.scenario_id}>Save</Button>}>
        {edit && <div className="space-y-4">
          <Field label="Name"><Input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} placeholder="Nightly policy test" autoFocus /></Field>
          <Field label="Scenario"><Select value={edit.scenario_id} onChange={(v) => setEdit({ ...edit, scenario_id: v })} options={scenarios.map((s) => ({ value: s.id, label: s.name }))} /></Field>
          <Field label="When" hint="Pick a preset or enter a cron expression (minute hour day month weekday)">
            <div className="flex gap-2"><Select className="w-56" value={CRON_PRESETS.some(([c]) => c === edit.cron) ? edit.cron : ""} placeholder="Custom" onChange={(v) => v && setEdit({ ...edit, cron: v })} options={CRON_PRESETS.map(([c, l]) => ({ value: c, label: l }))} />
              <Input className="mono" value={edit.cron} onChange={(e) => setEdit({ ...edit, cron: e.target.value })} /></div>
          </Field>
          <Field label="Duration (minutes)"><Input type="number" value={Math.round(edit.duration_s / 60)} onChange={(e) => setEdit({ ...edit, duration_s: Number(e.target.value) * 60 })} /></Field>
        </div>}
      </Dialog>
    </div>
  );
}

// ============================================================================================ Integrations
const KINDS: Record<string, { label: string; text: string }> = {
  fortigate: { label: "FortiGate", text: "REST API: status, policies, IPsec tunnels - and with read-write access otgen configures VLANs, policies, application control, IPS and logging." },
  fortianalyzer: { label: "FortiAnalyzer", text: "Forward logs to otgen via syslog - preferred log source when present." },
  fortindr: { label: "FortiNDR", text: "Detections via syslog (CEF) for detection tests." },
  syslog: { label: "Generic syslog", text: "Any device sending FortiOS key=value or CEF logs." },
};

export function IntegrationsPage() {
  const { data, isLoading } = useQuery({ queryKey: ["integrations"], queryFn: () => get<any>("/integrations"), refetchInterval: 15000 });
  const { data: evidence } = useQuery({ queryKey: ["evidence"], queryFn: () => get<any>("/evidence?limit=50"), refetchInterval: 10000 });
  const [edit, setEdit] = useState<any | null>(null);
  const [policies, setPolicies] = useState<any[] | null>(null);
  const [pushing, setPushing] = useState<any | null>(null);
  const { data: me } = useMe();
  const save = useMutation({
    mutationFn: (i: any) => (i.id ? put(`/integrations/${i.id}`, i) : post("/integrations", i)),
    onSuccess: () => { toast.success("Integration saved."); setEdit(null); queryClient.invalidateQueries({ queryKey: ["integrations"] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  const test = useMutation({ mutationFn: (id: string) => post<any>(`/integrations/${id}/test`), onSuccess: (r) => (r.ok ? toast.success(r.message) : toast.error(r.message)) });
  if (isLoading) return <PageLoader />;
  const sys = data?.syslog ?? {};
  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <PageHeader title="Integrations" description="Fortinet and syslog sources. Firewall logs become evidence in run results (matched policy, application control, IPS)." icon={<Plug className="size-5" />}
        actions={<Button variant="primary" onClick={() => setEdit({ kind: "fortigate", name: "", config: { host: "", port: 443, verify_tls: false, vdom: "", syslog_sources: [] }, secret: "", enabled: true })}><Plus className="size-4" />Add integration</Button>} />
      <Callout tone="blue" title={`Syslog receiver listening on port ${sys.port ?? "-"} (UDP and TCP)`}>
        Point FortiGate / FortiAnalyzer / FortiNDR syslog at this controller. Received {sys.received ?? 0} messages, parsed {sys.parsed ?? 0}, matched to runs {sys.correlated ?? 0}.
      </Callout>
      <div className="grid gap-4 md:grid-cols-2">
        {!data?.items?.length && <Card className="md:col-span-2"><EmptyState icon={<Plug className="size-5" />} title="No integrations yet" description="Integrations are optional. Without them otgen still verifies traffic end to end by itself." /></Card>}
        {data?.items?.map((i: any) => (
          <Card key={i.id} className="p-4">
            <div className="flex items-start justify-between">
              <div><div className="font-semibold">{i.name}</div><div className="text-xs text-muted">{KINDS[i.kind]?.label} {i.config.host && `- ${i.config.host}`}</div></div>
              {i.kind === "fortigate" && (i.status?.ok ? <Badge tone="green" dot>connected</Badge> : i.status?.error ? <Badge tone="red" dot>error</Badge> : <Badge>not tested</Badge>)}
            </div>
            {i.status?.ok && <div className="mt-3 text-sm space-y-1">
              <div className="text-muted">{i.status.hostname ?? i.status.model} - FortiOS {i.status.version}{i.status.policies !== undefined && ` - ${i.status.policies} policies`}</div>
              {i.status.tunnels?.length > 0 && <div className="flex flex-wrap gap-1">{i.status.tunnels.map((t: any) => <Badge key={t.name} tone={t.up ? "green" : "red"} dot>IPsec {t.name}</Badge>)}</div>}
            </div>}
            {i.status?.error && <p className="mt-2 text-xs text-red-600">{i.status.error}</p>}
            <div className="mt-4 flex gap-2">
              <Button size="sm" onClick={() => setEdit({ ...i, secret: "" })}>Edit</Button>
              <Button size="sm" onClick={() => test.mutate(i.id)} loading={test.isPending && test.variables === i.id}>Test</Button>
              {i.kind === "fortigate" && <Button size="sm" onClick={async () => { try { setPolicies(await get(`/integrations/${i.id}/policies`)); } catch (e) { toast.error((e as Error).message); } }}>Policies</Button>}
              {i.kind === "fortigate" && can(me, "engineer") && <Button size="sm" variant="primary" onClick={() => setPushing(i)}>Configure firewall...</Button>}
              <Button size="icon" variant="ghost" className="ml-auto" onClick={async () => { await del(`/integrations/${i.id}`); queryClient.invalidateQueries({ queryKey: ["integrations"] }); }}><Trash2 className="size-4" /></Button>
            </div>
          </Card>
        ))}
      </div>
      <Card>
        <CardHeader title="Latest firewall evidence" description={`${evidence?.total ?? 0} events stored`} />
        {!evidence?.items?.length ? <EmptyState title="No log events received yet" className="py-6" /> : (
          <Table>
            <thead><tr><th>Time</th><th>Source</th><th>Type</th><th>Connection</th><th>Action</th><th>Policy</th><th>App / Attack</th><th>Run</th></tr></thead>
            <tbody>{evidence.items.map((e: any) => (
              <tr key={e.id}><td className="text-xs text-muted">{fmtDate(e.ts)}</td><td>{e.source}</td><td>{e.log_type}</td>
                <td className="mono text-xs">{e.src_ip} &rarr; {e.dst_ip}:{e.dst_port}</td>
                <td><Badge tone={["deny", "block", "dropped", "reset"].includes(e.action) ? "red" : "green"}>{e.action}</Badge></td>
                <td>{e.policy_id ?? "-"} {e.policy_name}</td><td>{e.app ?? e.attack ?? "-"}</td>
                <td>{e.run_id ? <Link className="text-brand-700 dark:text-brand-300" to={`/runs/${e.run_id}`}>{e.run_id}</Link> : "-"}</td></tr>))}</tbody>
          </Table>
        )}
      </Card>
      <Dialog open={!!edit} onOpenChange={(o) => !o && setEdit(null)} title={edit?.id ? "Edit integration" : "Add integration"} wide
        footer={<Button variant="primary" onClick={() => save.mutate({ ...edit, secret: edit.secret || null })} loading={save.isPending} disabled={!edit?.name}>Save</Button>}>
        {edit && <div className="space-y-4">
          {!edit.id && <div className="grid gap-2 sm:grid-cols-2">{Object.entries(KINDS).map(([k, v]) => (
            <button key={k} onClick={() => setEdit({ ...edit, kind: k })} className={`rounded-xl border p-3 text-left cursor-pointer ${edit.kind === k ? "border-brand-500 bg-brand-500/5" : "border-line"}`}>
              <div className="font-medium text-sm">{v.label}</div><div className="text-xs text-muted">{v.text}</div></button>))}</div>}
          <Field label="Name"><Input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} placeholder="FGT-Lab" /></Field>
          {edit.kind === "fortigate" && <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Address"><Input value={edit.config.host} onChange={(e) => setEdit({ ...edit, config: { ...edit.config, host: e.target.value } })} placeholder="10.0.0.1" /></Field>
            <Field label="HTTPS port"><Input type="number" value={edit.config.port} onChange={(e) => setEdit({ ...edit, config: { ...edit.config, port: Number(e.target.value) } })} /></Field>
            <Field label="API token" hint={edit.has_secret ? "Stored. Enter a new token to replace it." : "REST API admin token. A read-only profile is enough for monitoring; to let otgen configure the firewall, give the profile read-write access."}>
              <Input type="password" value={edit.secret} onChange={(e) => setEdit({ ...edit, secret: e.target.value })} /></Field>
            <Field label="VDOM (optional)"><Input value={edit.config.vdom ?? ""} onChange={(e) => setEdit({ ...edit, config: { ...edit.config, vdom: e.target.value } })} placeholder="root" /></Field>
            <div className="sm:col-span-2"><Switch checked={!!edit.config.verify_tls} onChange={(v) => setEdit({ ...edit, config: { ...edit.config, verify_tls: v } })} label="Verify TLS certificate" description="Leave off for the factory self-signed certificate." /></div>
          </div>}
          <Field label="Syslog sender addresses (optional)" hint="Comma separated. Helps to label events from this source.">
            <Input className="mono" value={(edit.config.syslog_sources ?? []).join(", ")} onChange={(e) => setEdit({ ...edit, config: { ...edit.config, syslog_sources: e.target.value.split(",").map((x: string) => x.trim()).filter(Boolean) } })} />
          </Field>
        </div>}
      </Dialog>
      <FirewallPushDialog integration={pushing} open={!!pushing} onOpenChange={(o) => !o && setPushing(null)} />
      <Dialog open={!!policies} onOpenChange={(o) => !o && setPolicies(null)} title="FortiGate policies" wide="xl">
        <Table>
          <thead><tr><th>ID</th><th>Name</th><th>From</th><th>To</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Inspection</th></tr></thead>
          <tbody>{policies?.map((p) => (
            <tr key={p.id}><td>{p.id}</td><td>{p.name}</td><td>{p.srcintf}</td><td>{p.dstintf}</td><td className="text-xs">{p.srcaddr}</td><td className="text-xs">{p.dstaddr}</td><td className="text-xs">{p.service}</td>
              <td><Badge tone={p.action === "accept" ? "green" : "red"}>{p.action}</Badge></td><td className="text-xs">{[p.application_list && `App: ${p.application_list}`, p.ips_sensor && `IPS: ${p.ips_sensor}`].filter(Boolean).join(", ") || "-"}</td></tr>))}</tbody>
        </Table>
      </Dialog>
    </div>
  );
}

// ============================================================================================ Settings
export function SettingsPage() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "general";
  const { data: me } = useMe();
  const admin = can(me, "admin");
  const tabs = [
    { value: "general", label: "General" }, { value: "safety", label: "Safety" }, { value: "account", label: "Account & tokens" },
    { value: "certificate", label: "Certificate" }, { value: "assistant", label: "AI assistant" },
    ...(admin ? [{ value: "users", label: "Users" }, { value: "notifications", label: "Notifications" }, { value: "backup", label: "Backup" }, { value: "audit", label: "Audit log" }] : []),
  ];
  return (
    <div className="p-6 max-w-5xl mx-auto space-y-5">
      <PageHeader title="Settings" icon={<Settings className="size-5" />} />
      <Tabs value={tab} onValueChange={(v) => setParams({ tab: v })} tabs={tabs} />
      {tab === "general" && <GeneralSettings admin={admin} />}
      {tab === "safety" && <SafetySettings admin={admin} />}
      {tab === "account" && <AccountSettings />}
      {tab === "certificate" && <CertificateSettings admin={admin} />}
      {tab === "assistant" && <AssistantSettings admin={admin} />}
      {tab === "users" && admin && <UsersSettings />}
      {tab === "notifications" && admin && <NotificationSettings />}
      {tab === "backup" && admin && <BackupSettings />}
      {tab === "audit" && admin && <AuditLog />}
    </div>
  );
}

function useSettings() {
  return useQuery({ queryKey: ["settings"], queryFn: () => get<any>("/settings") });
}
function useSaveSettings() {
  return useMutation({ mutationFn: (b: any) => patch("/settings", b), onSuccess: () => { toast.success("Saved."); queryClient.invalidateQueries({ queryKey: ["settings"] }); }, onError: (e: Error) => toast.error(e.message) });
}

function GeneralSettings({ admin }: { admin: boolean }) {
  const { data } = useSettings();
  const save = useSaveSettings();
  const [f, setF] = useState<any>(null);
  useEffect(() => { if (data) setF(data); }, [data]);
  if (!f) return <PageLoader />;
  return (
    <Card className="p-5 space-y-5">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Controller name"><Input value={f.controller_name} disabled={!admin} onChange={(e) => setF({ ...f, controller_name: e.target.value })} /></Field>
        <Field label="Address used by nodes"><Input value={f.controller_address ?? ""} disabled={!admin} onChange={(e) => setF({ ...f, controller_address: e.target.value })} /></Field>
        <Field label="Keep metrics and logs (days)"><Input type="number" value={f.retention_days} disabled={!admin} onChange={(e) => setF({ ...f, retention_days: Number(e.target.value) })} /></Field>
        <Field label="Trusted subnet for auto-adoption" hint="e.g. 10.0.0.0/24 (only with trusted lab mode)"><Input className="mono" value={f.trusted_subnet ?? ""} disabled={!admin} onChange={(e) => setF({ ...f, trusted_subnet: e.target.value || null })} /></Field>
      </div>
      <Switch checked={f.auto_discovery} disabled={!admin} onChange={(v) => setF({ ...f, auto_discovery: v })} label="Automatic discovery (mDNS)" description="Nodes on the management network find the controller by themselves. Takes effect after a controller restart." />
      <Switch checked={f.trusted_lab_mode} disabled={!admin} onChange={(v) => setF({ ...f, trusted_lab_mode: v })} label="Trusted lab mode" description="Adopt new nodes automatically." />
      {admin && <div className="flex justify-end"><Button variant="primary" loading={save.isPending} onClick={() => save.mutate({ controller_name: f.controller_name, controller_address: f.controller_address || null, retention_days: f.retention_days, trusted_subnet: f.trusted_subnet, auto_discovery: f.auto_discovery, trusted_lab_mode: f.trusted_lab_mode })}>Save</Button></div>}
    </Card>
  );
}

function SafetySettings({ admin }: { admin: boolean }) {
  const { data } = useSettings();
  const save = useSaveSettings();
  const [s, setS] = useState<any>(null);
  useEffect(() => { if (data) setS({ ...data.safety, allowed: data.safety.allowed_cidrs.join("\n") }); }, [data]);
  if (!s) return <PageLoader />;
  return (
    <Card className="p-5 space-y-5">
      <Callout tone="amber" title="Protects real equipment">These limits are enforced on the controller and again on every node.</Callout>
      <Field label="Allowed target networks" hint="One per line. Traffic to other addresses is refused."><Textarea className="mono" rows={5} value={s.allowed} disabled={!admin} onChange={(e) => setS({ ...s, allowed: e.target.value })} /></Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Max requests/s per connection"><Input type="number" value={s.max_pps_per_flow} disabled={!admin} onChange={(e) => setS({ ...s, max_pps_per_flow: Number(e.target.value) })} /></Field>
        <Field label="Max requests/s per node"><Input type="number" value={s.max_pps_per_node} disabled={!admin} onChange={(e) => setS({ ...s, max_pps_per_node: Number(e.target.value) })} /></Field>
      </div>
      <Switch checked={s.allow_dangerous_on_external} disabled={!admin} onChange={(v) => setS({ ...s, allow_dangerous_on_external: v })} label="Allow dangerous operations on external devices" description="CPU stop, malformed frames, method calls etc. against real devices." />
      {admin && <div className="flex justify-end"><Button variant="primary" loading={save.isPending} onClick={() => save.mutate({ safety: { allowed_cidrs: s.allowed.split(/\s+/).filter(Boolean), max_pps_per_flow: s.max_pps_per_flow, max_pps_per_node: s.max_pps_per_node, allow_dangerous_on_external: s.allow_dangerous_on_external } })}>Save</Button></div>}
    </Card>
  );
}

type TlsInfo = {
  mode: "ca" | "legacy" | "off"; ca_fingerprint?: string; ca_not_after?: string; names?: string[]; not_after?: string; issued_at?: string;
  served_fingerprint?: string; nodes?: { id: string; name: string; online: boolean; ready: boolean }[];
};

function CertificateSettings({ admin }: { admin: boolean }) {
  const { data, isLoading } = useQuery({ queryKey: ["tls"], queryFn: () => get<TlsInfo>("/tls"), refetchInterval: 10000 });
  const [confirm, setConfirm] = useState(false);
  const done = (msg: string) => (r: TlsInfo) => { queryClient.setQueryData(["tls"], r); toast.success(msg); setConfirm(false); };
  const switchNow = useMutation({ mutationFn: () => post<TlsInfo>("/tls/switch", {}), onSuccess: done("The controller now uses the certificate from its own CA."), onError: (e: Error) => toast.error(e.message) });
  const renew = useMutation({ mutationFn: () => post<TlsInfo>("/tls/renew", {}), onSuccess: done("Certificate issued again."), onError: (e: Error) => toast.error(e.message) });
  if (isLoading || !data) return <PageLoader />;
  if (data.mode === "off") return <Card className="p-5"><Callout tone="amber" title="No HTTPS">This controller runs without HTTPS (development mode). There is no certificate.</Callout></Card>;
  const nodes = data.nodes ?? [];
  const waiting = nodes.filter((n) => !n.ready);
  return (
    <div className="space-y-5">
      {data.mode === "legacy" && (
        <Card className="p-5 space-y-3">
          <Callout tone="amber" title="Switching to the controller's own CA">
            The controller still serves its old self-signed certificate. Nodes learn the new CA over their trusted connection; once every adopted node trusts it,
            the controller switches by itself. {nodes.length ? `${nodes.length - waiting.length} of ${nodes.length} nodes are ready.` : ""}
          </Callout>
          {nodes.length > 0 && (
            <Table><thead><tr><th>Node</th><th>Connected</th><th>Trusts the CA</th></tr></thead>
              <tbody>{nodes.map((n) => <tr key={n.id}><td>{n.name}</td><td>{n.online ? "yes" : "no"}</td>
                <td><Badge tone={n.ready ? "green" : "amber"} dot>{n.ready ? "ready" : "waiting"}</Badge></td></tr>)}</tbody></Table>
          )}
          {waiting.length > 0 && <div className="text-xs text-muted">A node that is switched off or runs an older agent version cannot learn the CA. Update or start it, or switch now and reset the controller trust on its console afterwards.</div>}
          {admin && <div className="flex justify-end"><Button onClick={() => setConfirm(true)}>Switch now...</Button></div>}
        </Card>
      )}
      <Card className="p-5 space-y-4">
        <div className="flex items-center gap-2">
          <div className="font-medium">Controller certificate</div>
          <Badge tone="green" dot>Issued by this controller's CA</Badge>
        </div>
        <div className="text-sm text-muted">
          Issued again automatically when the controller's address changes or it is close to expiry - nodes, the CLI and AI assistants keep trusting it,
          because they trust the CA.
        </div>
        <div className="grid gap-3 sm:grid-cols-[180px_1fr] text-sm">
          <div className="text-muted">Valid for</div>
          <div className="flex flex-wrap gap-1.5">{(data.names ?? []).map((n) => <span key={n} className="mono text-xs rounded border border-line px-1.5 py-0.5">{n}</span>)}</div>
          <div className="text-muted">Issued / expires</div><div>{data.issued_at ? fmtDate(data.issued_at) : "-"} / {data.not_after ? fmtDate(data.not_after) : "-"}</div>
          <div className="text-muted">CA fingerprint (SHA-256)</div><div className="mono text-xs break-all">{data.ca_fingerprint}</div>
          {data.mode === "legacy" && <><div className="text-muted">Served now (old certificate)</div><div className="mono text-xs break-all">{data.served_fingerprint}</div></>}
        </div>
        {admin && <div className="flex justify-end"><Button loading={renew.isPending} onClick={() => renew.mutate()}>Issue again now</Button></div>}
      </Card>
      <Card className="p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="font-medium">Trust this controller on your computer</div>
          <a href="/api/v1/tls/ca.crt"><Button variant="primary"><Download className="size-4" />Download CA (otgen-ca.crt)</Button></a>
        </div>
        <div className="text-sm space-y-2">
          <div><b>Browser (Windows):</b> double-click <span className="mono">otgen-ca.crt</span> - Install certificate - Current user - "Place all certificates in the following store" -
            Trusted Root Certification Authorities. Restart the browser; the warning on this page disappears.</div>
          <div><b>Claude Code / Node.js:</b> <span className="mono">setx NODE_EXTRA_CA_CERTS "%USERPROFILE%\Downloads\otgen-ca.crt"</span>, then open a new terminal.</div>
          <div><b>otgen CLI:</b> <span className="mono">otgen login {window.location.origin}</span> shows the CA fingerprint - compare it with the one above.</div>
        </div>
        <div className="text-xs text-muted">The CA is specific to this controller. Import it only on computers that should trust this controller.</div>
      </Card>
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} title="Switch to the new certificate now?" confirmLabel="Switch now" danger={waiting.length > 0}
        loading={switchNow.isPending} onConfirm={() => switchNow.mutate()}
        message={waiting.length ? `${waiting.map((n) => n.name).join(", ")} ${waiting.length === 1 ? "does" : "do"} not trust the CA yet and will refuse the new certificate until the controller trust is reset on the node console.` : "Every node trusts the CA. Browsers that do not trust it yet show a new certificate warning once."} />
    </div>
  );
}

const MCP_AUTH = [
  { value: "password", label: "User name and password", description: "Sign in as an otgen user. The assistant gets that user's role." },
  { value: "token", label: "API token", description: "Send an otgen API token (Settings - Account & tokens). The token's role applies." },
  { value: "none", label: "No authentication", description: "Anyone who can reach this controller can use the assistant access. Lab networks only." },
];

function CopyBlock({ label, text }: { label: React.ReactNode; text: string }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <div className="text-sm">{label}</div>
        <Button size="sm" onClick={() => { navigator.clipboard.writeText(text); toast.success("Copied."); }}><Copy className="size-3.5" />Copy</Button>
      </div>
      <pre className="mono text-[11.5px] leading-relaxed bg-slate-950 text-slate-100 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap break-all">{text}</pre>
    </div>
  );
}

function AssistantSettings({ admin }: { admin: boolean }) {
  const { data } = useSettings();
  const save = useSaveSettings();
  const [f, setF] = useState<{ mcp_enabled: boolean; mcp_auth: string; mcp_anonymous_role: string } | null>(null);
  const [cred, setCred] = useState({ user: "", password: "" });
  useEffect(() => { if (data) setF({ mcp_enabled: !!data.mcp_enabled, mcp_auth: data.mcp_auth ?? "password", mcp_anonymous_role: data.mcp_anonymous_role ?? "engineer" }); }, [data]);
  if (!f || !data) return <PageLoader />;
  const saved = { mcp_enabled: !!data.mcp_enabled, mcp_auth: data.mcp_auth ?? "password", mcp_anonymous_role: data.mcp_anonymous_role ?? "engineer" };
  const dirty = JSON.stringify(saved) !== JSON.stringify(f);
  const base = String(data.controller_address || window.location.origin).replace(/\/+$/, "");
  const url = `${base}/mcp`;
  const header = saved.mcp_auth === "token" ? "Authorization: Bearer <your API token>"
    : saved.mcp_auth === "password" ? `Authorization: Basic ${cred.user && cred.password ? btoa(unescape(encodeURIComponent(`${cred.user}:${cred.password}`))) : "<user:password, Base64>"}`
    : null;
  const command = `claude mcp add --transport http otgen ${url}${header ? ` --header "${header}"` : ""}`;
  const json = JSON.stringify({ mcpServers: { otgen: { type: "http", url, ...(header ? { headers: { [header.split(": ")[0]]: header.split(": ").slice(1).join(": ") } } : {}) } } }, null, 2);

  return (
    <div className="space-y-5">
      <Card className="p-5 space-y-5">
        <div className="text-sm text-muted">
          AI assistants such as Claude Code can use otgen through the Model Context Protocol (MCP): read nodes, segments, policy and results,
          build and change scenarios, start runs and preview the firewall configuration. They cannot apply firewall changes or manage users,
          tokens, backups or settings.
        </div>
        <Switch checked={f.mcp_enabled} disabled={!admin} onChange={(v) => setF({ ...f, mcp_enabled: v })}
          label="Allow AI assistants (MCP)" description={`Offered at ${url}. Also switches the local otgen-mcp server on or off.`} />
        <div className={f.mcp_enabled ? "space-y-3" : "space-y-3 opacity-50 pointer-events-none"}>
          <div className="text-sm font-medium">Sign-in</div>
          <div className="grid gap-2 sm:grid-cols-3">
            {MCP_AUTH.map((m) => (
              <button key={m.value} type="button" disabled={!admin} onClick={() => setF({ ...f, mcp_auth: m.value })}
                className={`text-left rounded-lg border p-3 transition-colors ${f.mcp_auth === m.value ? "border-brand-500 bg-brand-500/8 ring-1 ring-brand-500" : "border-line hover:bg-panel-2"} disabled:cursor-not-allowed`}>
                <div className="text-sm font-medium">{m.label}</div>
                <div className="text-xs text-muted mt-1">{m.description}</div>
              </button>
            ))}
          </div>
          {f.mcp_auth === "none" && (
            <div className="space-y-3">
              <Field label="What the assistant may do without sign-in" hint="Viewer: read only. Operator: also start and stop runs. Engineer: also edit scenarios.">
                <Select className="w-48" value={f.mcp_anonymous_role} disabled={!admin} onChange={(v) => setF({ ...f, mcp_anonymous_role: v })}
                  options={["viewer", "operator", "engineer"].map((r) => ({ value: r, label: r }))} />
              </Field>
              <Callout tone="amber" title="No authentication">Every device that reaches this controller can then read your setup and, as operator or engineer, start traffic. Use this only on an isolated lab network.</Callout>
            </div>
          )}
        </div>
        {admin && <div className="flex justify-end"><Button variant="primary" disabled={!dirty} loading={save.isPending} onClick={() => save.mutate(f)}>Save</Button></div>}
      </Card>

      <Card className="p-5 space-y-4">
        <div className="flex items-center gap-2">
          <div className="font-medium">Connect Claude Code</div>
          <Badge tone={saved.mcp_enabled ? "green" : "neutral"} dot>{saved.mcp_enabled ? "On" : "Off"}</Badge>
        </div>
        {!saved.mcp_enabled ? (
          <div className="text-sm text-muted">Turn on "Allow AI assistants" and save to connect an assistant.</div>
        ) : (
          <>
            {saved.mcp_auth === "password" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="User name" hint="Only used here to build the command - not sent or stored."><Input value={cred.user} autoComplete="off" onChange={(e) => setCred({ ...cred, user: e.target.value })} /></Field>
                <Field label="Password"><Input type="password" value={cred.password} autoComplete="new-password" onChange={(e) => setCred({ ...cred, password: e.target.value })} /></Field>
              </div>
            )}
            {saved.mcp_auth === "token" && (
              <div className="text-sm text-muted">Create a token under <Link className="text-brand-600 hover:underline" to="/settings?tab=account">Account & tokens</Link> (role engineer to build scenarios) and put it in place of <span className="mono">&lt;your API token&gt;</span>.</div>
            )}
            <CopyBlock label={<><b>Terminal</b> <span className="text-muted">- adds the server to Claude Code</span></>} text={command} />
            <CopyBlock label={<><b>Or .mcp.json</b> <span className="text-muted">- in your project folder</span></>} text={json} />
            {header && <div className="text-xs text-muted">Claude Code keeps the {saved.mcp_auth === "token" ? "token" : "password"} in its configuration file. Use a dedicated otgen {saved.mcp_auth === "token" ? "token" : "user"} for the assistant, so you can revoke it on its own.</div>}
            {url.startsWith("https:") && (
              <Callout tone="blue" title="Let Claude Code trust this controller">
                Claude Code checks the controller's certificate. Download <a className="text-brand-600 hover:underline" href="/api/v1/tls/ca.crt">the controller's CA</a> and
                point <span className="mono">NODE_EXTRA_CA_CERTS</span> at the file before starting Claude Code, e.g.
                <span className="mono"> setx NODE_EXTRA_CA_CERTS "%USERPROFILE%\Downloads\otgen-ca.crt"</span> (Windows, new terminal afterwards).
                See <Link className="text-brand-600 hover:underline" to="/settings?tab=certificate">Certificate</Link>.
              </Callout>
            )}
          </>
        )}
      </Card>
    </div>
  );
}

function AccountSettings() {
  const { data: tokens = [] } = useQuery({ queryKey: ["tokens"], queryFn: () => get<any[]>("/tokens") });
  const [pw, setPw] = useState({ current_password: "", new_password: "" });
  const [tokenName, setTokenName] = useState("");
  const [role, setRole] = useState("operator");
  const [created, setCreated] = useState<string | null>(null);
  const change = useMutation({ mutationFn: () => post("/auth/password", pw), onSuccess: () => { toast.success("Password changed."); setPw({ current_password: "", new_password: "" }); }, onError: (e: Error) => toast.error(e.message) });
  const create = useMutation({ mutationFn: () => post<any>("/tokens", { name: tokenName, role }), onSuccess: (r) => { setCreated(r.token); setTokenName(""); queryClient.invalidateQueries({ queryKey: ["tokens"] }); }, onError: (e: Error) => toast.error(e.message) });
  return (
    <div className="space-y-5">
      <Card className="p-5 space-y-4 max-w-lg">
        <div className="font-medium">Change password</div>
        <Field label="Current password"><Input type="password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} /></Field>
        <Field label="New password" hint="At least 8 characters"><Input type="password" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} /></Field>
        <Button variant="primary" onClick={() => change.mutate()} loading={change.isPending} disabled={pw.new_password.length < 8}>Change password</Button>
      </Card>
      <Card>
        <CardHeader title="API tokens" description="For the CLI, CI pipelines and scripts (Authorization: Bearer <token>)." />
        <div className="flex flex-wrap gap-2 px-5 pb-4">
          <Input className="max-w-xs" placeholder="Token name, e.g. gitlab-ci" value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
          <Select className="w-36" value={role} onChange={setRole} options={["viewer", "operator", "engineer", "admin"].map((r) => ({ value: r, label: r }))} />
          <Button onClick={() => create.mutate()} disabled={!tokenName} loading={create.isPending}><Plus className="size-4" />Create token</Button>
        </div>
        {created && <div className="mx-5 mb-4"><Callout tone="green" title="Copy this token now - it is shown only once" action={<Button size="sm" onClick={() => { navigator.clipboard.writeText(created); toast.success("Copied."); }}><Copy className="size-3.5" />Copy</Button>}><span className="mono break-all">{created}</span></Callout></div>}
        {tokens.length > 0 && <Table><thead><tr><th>Name</th><th>Role</th><th>Created</th><th>Last used</th><th>Expires</th><th /></tr></thead>
          <tbody>{tokens.map((t) => <tr key={t.id}><td>{t.name}</td><td>{t.role}</td><td>{ago(t.created_at)}</td><td>{ago(t.last_used)}</td><td>{t.expires_at ? fmtDate(t.expires_at) : "never"}</td>
            <td><Button size="icon" variant="ghost" onClick={async () => { await del(`/tokens/${t.id}`); queryClient.invalidateQueries({ queryKey: ["tokens"] }); }}><Trash2 className="size-4" /></Button></td></tr>)}</tbody></Table>}
      </Card>
    </div>
  );
}

function UsersSettings() {
  const { data: users = [] } = useQuery({ queryKey: ["users"], queryFn: () => get<any[]>("/users") });
  const [nu, setNu] = useState<any | null>(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["users"] });
  const create = useMutation({ mutationFn: () => post("/users", nu), onSuccess: () => { setNu(null); refresh(); toast.success("User created."); }, onError: (e: Error) => toast.error(e.message) });
  return (
    <Card>
      <CardHeader title="Users" description="Viewer: read only. Operator: start and stop runs. Engineer: edit scenarios and networks. Admin: everything."
        actions={<Button size="sm" variant="primary" onClick={() => setNu({ username: "", password: "", role: "operator" })}><Plus className="size-4" />User</Button>} />
      <Table><thead><tr><th>User</th><th>Role</th><th>Last login</th><th>Status</th><th /></tr></thead>
        <tbody>{users.map((u) => (
          <tr key={u.id}><td className="font-medium">{u.username}</td>
            <td><Select className="h-8 w-32" value={u.role} onChange={async (v) => { try { await patch(`/users/${u.id}`, { role: v }); refresh(); } catch (e) { toast.error((e as Error).message); } }} options={["viewer", "operator", "engineer", "admin"].map((r) => ({ value: r, label: r }))} /></td>
            <td>{ago(u.last_login)}</td>
            <td><Switch checked={!u.disabled} onChange={async (v) => { try { await patch(`/users/${u.id}`, { disabled: !v }); refresh(); } catch (e) { toast.error((e as Error).message); } }} /></td>
            <td><Button size="icon" variant="ghost" onClick={async () => { try { await del(`/users/${u.id}`); refresh(); } catch (e) { toast.error((e as Error).message); } }}><Trash2 className="size-4" /></Button></td></tr>))}</tbody></Table>
      <Dialog open={!!nu} onOpenChange={(o) => !o && setNu(null)} title="New user" footer={<Button variant="primary" onClick={() => create.mutate()} loading={create.isPending}>Create</Button>}>
        {nu && <div className="space-y-4">
          <Field label="Username"><Input value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} autoFocus /></Field>
          <Field label="Password" hint="At least 8 characters"><Input type="password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} /></Field>
          <Field label="Role"><Select value={nu.role} onChange={(v) => setNu({ ...nu, role: v })} options={["viewer", "operator", "engineer", "admin"].map((r) => ({ value: r, label: r }))} /></Field>
        </div>}
      </Dialog>
    </Card>
  );
}

function NotificationSettings() {
  const { data = [] } = useQuery({ queryKey: ["notifications"], queryFn: () => get<any[]>("/notifications") });
  const [edit, setEdit] = useState<any | null>(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["notifications"] });
  const save = useMutation({ mutationFn: () => (edit.id ? put(`/notifications/${edit.id}`, edit) : post("/notifications", edit)), onSuccess: () => { setEdit(null); refresh(); }, onError: (e: Error) => toast.error(e.message) });
  return (
    <Card>
      <CardHeader title="Notifications" description="Get a message when a run finishes or fails." actions={<Button size="sm" variant="primary" onClick={() => setEdit({ name: "", kind: "teams", url: "", events: ["run.failed", "run.completed"], enabled: true })}><Plus className="size-4" />Channel</Button>} />
      {!data.length ? <EmptyState title="No channels" className="py-6" /> : <Table><thead><tr><th>Name</th><th>Type</th><th>Events</th><th /></tr></thead>
        <tbody>{data.map((c) => <tr key={c.id}><td className="font-medium cursor-pointer" onClick={() => setEdit(c)}>{c.name}</td><td>{c.kind}</td><td>{c.events.join(", ")}</td>
          <td className="text-right"><Button size="sm" onClick={async () => { const r = await post<any>(`/notifications/${c.id}/test`); r.ok ? toast.success(r.message) : toast.error(r.message); }}>Test</Button>
            <Button size="icon" variant="ghost" onClick={async () => { await del(`/notifications/${c.id}`); refresh(); }}><Trash2 className="size-4" /></Button></td></tr>)}</tbody></Table>}
      <Dialog open={!!edit} onOpenChange={(o) => !o && setEdit(null)} title="Notification channel" footer={<Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={!edit?.name || !edit?.url}>Save</Button>}>
        {edit && <div className="space-y-4">
          <Field label="Name"><Input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
          <Field label="Type"><Select value={edit.kind} onChange={(v) => setEdit({ ...edit, kind: v })} options={[{ value: "teams", label: "Microsoft Teams (incoming webhook)" }, { value: "slack", label: "Slack (incoming webhook)" }, { value: "webhook", label: "Generic webhook (JSON)" }]} /></Field>
          <Field label="Webhook URL"><Input value={edit.url} onChange={(e) => setEdit({ ...edit, url: e.target.value })} /></Field>
          <div className="space-y-2">{["run.completed", "run.failed"].map((ev) => <Switch key={ev} checked={edit.events.includes(ev)} label={ev === "run.failed" ? "Run failed or verdicts failed" : "Run completed"}
            onChange={(v) => setEdit({ ...edit, events: v ? [...edit.events, ev] : edit.events.filter((x: string) => x !== ev) })} />)}</div>
        </div>}
      </Dialog>
    </Card>
  );
}

function BackupSettings() {
  const file = useRef<HTMLInputElement>(null);
  const [pending, setPending] = useState<any | null>(null);
  const restore = useMutation({ mutationFn: () => post<any>("/backup/restore", pending), onSuccess: (r) => { toast.success(r.message); setPending(null); queryClient.invalidateQueries(); }, onError: (e: Error) => toast.error(e.message) });
  return (
    <Card className="p-5 space-y-4">
      <div><div className="font-medium">Backup</div><p className="text-sm text-muted">Settings, users, networks, nodes, profiles and scenarios in one file. Run results are not included.</p></div>
      <div className="flex gap-2">
        <a href="/api/v1/backup"><Button variant="primary"><Download className="size-4" />Download backup</Button></a>
        <input ref={file} type="file" accept=".json" className="hidden" onChange={async (e) => { const f = e.target.files?.[0]; if (f) setPending(JSON.parse(await f.text())); }} />
        <Button onClick={() => file.current?.click()}><Upload className="size-4" />Restore from file</Button>
      </div>
      <ConfirmDialog open={!!pending} onOpenChange={() => setPending(null)} title="Restore backup" danger confirmLabel="Restore" typeToConfirm="RESTORE" loading={restore.isPending}
        message={<>The current configuration is <b>replaced</b> with the backup from {pending?.created_at ? fmtDate(pending.created_at) : "the file"}.</>} onConfirm={() => restore.mutate()} />
    </Card>
  );
}

function AuditLog() {
  const { data = [] } = useQuery({ queryKey: ["audit"], queryFn: () => get<any[]>("/audit?limit=500") });
  return (
    <Card><Table><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th></tr></thead>
      <tbody>{data.map((a) => <tr key={a.id}><td className="text-xs text-muted">{fmtDate(a.ts)}</td><td>{a.username}</td><td className="mono text-xs">{a.action}</td><td>{a.target}</td></tr>)}</tbody></Table></Card>
  );
}
