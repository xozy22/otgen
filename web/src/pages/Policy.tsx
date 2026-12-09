import { useMutation, useQuery } from "@tanstack/react-query";
import { Grid3x3, Plus, ShieldCheck, Wand2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { Button, Callout, Card, CardHeader, Dialog, EmptyState, Field, Input, PageHeader, PageLoader, Select, Switch, Table } from "@/components/ui";
import { get, post, put } from "@/lib/api";
import type { ProtocolT, Segment, Zone } from "@/lib/types";
import { CATEGORY_LABEL, OUTCOME_LABEL, cn } from "@/lib/utils";

interface Rule { source_zone: string; target_zone: string; protocol: string; category: string; outcome: string }
interface Policy { default_outcome: string; rules: Rule[] }

export function PolicyPage() {
  const navigate = useNavigate();
  const { data: policy, isLoading } = useQuery({ queryKey: ["policy"], queryFn: () => get<Policy>("/policy") });
  const { data: zones = [] } = useQuery({ queryKey: ["zones"], queryFn: () => get<Zone[]>("/zones") });
  const { data: protocols = [] } = useQuery({ queryKey: ["protocols"], queryFn: () => get<ProtocolT[]>("/protocols") });
  const { data: segments = [] } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments") });
  const [draft, setDraft] = useState<Policy | null>(null);
  const [gen, setGen] = useState(false);
  useEffect(() => { if (policy) setDraft(policy); }, [policy]);
  const save = useMutation({ mutationFn: (p: Policy) => put("/policy", p), onSuccess: () => toast.success("Policy saved.") });
  if (isLoading || !draft) return <PageLoader />;
  const update = (p: Policy) => { setDraft(p); save.mutate(p); };
  const zoneName = (id: string) => (id === "*" ? "Any zone" : zones.find((z) => z.id === id)?.name ?? id);

  const cellRule = (s: string, t: string) => draft.rules.find((r) => r.source_zone === s && r.target_zone === t && r.protocol === "*" && r.category === "*");
  const cycle = (s: string, t: string) => {
    const r = cellRule(s, t);
    const order = [undefined, "allow", "block"];
    const next = order[(order.indexOf(r?.outcome) + 1) % order.length];
    const rules = draft.rules.filter((x) => x !== r);
    if (next) rules.push({ source_zone: s, target_zone: t, protocol: "*", category: "*", outcome: next });
    update({ ...draft, rules });
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <PageHeader title="Policy" description="What should your firewalls allow between zones? otgen turns this into expectations and checks it."
        icon={<ShieldCheck className="size-5" />} actions={<Button variant="primary" onClick={() => setGen(true)} disabled={segments.length < 2}><Wand2 className="size-4" />Generate matrix test</Button>} />
      {zones.length === 0 && <Callout tone="amber" title="No zones yet">Create zones on the Networks page and assign segments to them to use the zone matrix.</Callout>}
      <Card>
        <CardHeader title="Zone matrix" description="Click a cell to cycle: not set -> allow -> block. Fine-grained rules (per protocol or operation type) below." />
        <div className="overflow-x-auto px-5 pb-5">
          <table className="text-sm">
            <thead><tr><th className="p-2 text-left text-xs text-muted font-medium">From \ To</th>{zones.map((z) => <th key={z.id} className="p-2 text-xs font-medium"><span className="inline-flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: z.color }} />{z.name}</span></th>)}</tr></thead>
            <tbody>{zones.map((s) => (
              <tr key={s.id}><td className="p-2 text-xs font-medium whitespace-nowrap"><span className="inline-flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: s.color }} />{s.name}</span></td>
                {zones.map((t) => {
                  const r = cellRule(s.id, t.id);
                  return (
                    <td key={t.id} className="p-1">
                      <button onClick={() => cycle(s.id, t.id)} className={cn("h-11 w-28 rounded-lg border text-xs font-medium cursor-pointer transition",
                        r?.outcome === "allow" ? "border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300" :
                          r?.outcome === "block" ? "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300" : "border-dashed border-line text-muted hover:bg-panel-2")}>
                        {r ? OUTCOME_LABEL[r.outcome] : `default (${draft.default_outcome})`}
                      </button>
                    </td>
                  );
                })}</tr>
            ))}</tbody>
          </table>
          <div className="mt-4 max-w-xs"><Field label="Default for everything not listed"><Select value={draft.default_outcome} onChange={(v) => update({ ...draft, default_outcome: v })}
            options={[{ value: "block", label: "Blocked" }, { value: "allow", label: "Allowed" }]} /></Field></div>
        </div>
      </Card>
      <Card>
        <CardHeader title="Detailed rules" description="E.g. allow Modbus reads from Operations to Cell, but block writes. The most specific rule wins."
          actions={<Button size="sm" onClick={() => update({ ...draft, rules: [...draft.rules, { source_zone: "*", target_zone: "*", protocol: "modbus", category: "write", outcome: "block" }] })}><Plus className="size-4" />Rule</Button>} />
        {!draft.rules.filter((r) => r.protocol !== "*" || r.category !== "*").length ? <EmptyState title="No detailed rules" className="py-6" /> : (
          <Table>
            <thead><tr><th>From</th><th>To</th><th>Protocol</th><th>Operation type</th><th>Outcome</th><th /></tr></thead>
            <tbody>{draft.rules.map((r, i) => (r.protocol === "*" && r.category === "*") ? null : (
              <tr key={i}>
                {(["source_zone", "target_zone"] as const).map((k) => (
                  <td key={k}><Select className="h-8" value={r[k]} onChange={(v) => update({ ...draft, rules: draft.rules.map((x, j) => (j === i ? { ...x, [k]: v } : x)) })}
                    options={[{ value: "*", label: "Any zone" }, ...zones.map((z) => ({ value: z.id, label: z.name }))]} /></td>
                ))}
                <td><Select className="h-8" value={r.protocol} onChange={(v) => update({ ...draft, rules: draft.rules.map((x, j) => (j === i ? { ...x, protocol: v } : x)) })}
                  options={[{ value: "*", label: "Any protocol" }, ...protocols.map((p) => ({ value: p.name, label: p.display_name }))]} /></td>
                <td><Select className="h-8" value={r.category} onChange={(v) => update({ ...draft, rules: draft.rules.map((x, j) => (j === i ? { ...x, category: v } : x)) })}
                  options={[{ value: "*", label: "Any" }, ...Object.entries(CATEGORY_LABEL).map(([k, l]) => ({ value: k, label: l }))]} /></td>
                <td><Select className="h-8" value={r.outcome} onChange={(v) => update({ ...draft, rules: draft.rules.map((x, j) => (j === i ? { ...x, outcome: v } : x)) })}
                  options={["allow", "block", "block_drop", "block_reject"].map((o) => ({ value: o, label: OUTCOME_LABEL[o] }))} /></td>
                <td><Button size="icon" variant="ghost" onClick={() => update({ ...draft, rules: draft.rules.filter((_, j) => j !== i) })}><X className="size-4" /></Button></td>
              </tr>
            ))}</tbody>
          </Table>
        )}
      </Card>
      <GenerateDialog open={gen} onOpenChange={setGen} segments={segments} protocols={protocols} onDone={(id) => navigate(`/scenarios/${id}`)} zoneName={zoneName} zones={zones} />
    </div>
  );
}

function GenerateDialog({ open, onOpenChange, segments, protocols, onDone, zones }: {
  open: boolean; onOpenChange: (o: boolean) => void; segments: Segment[]; protocols: ProtocolT[]; onDone: (id: string) => void;
  zoneName: (id: string) => string; zones: Zone[];
}) {
  const [segs, setSegs] = useState<string[]>([]);
  const [protos, setProtos] = useState<string[]>(["modbus", "s7", "opcua"]);
  const [icmp, setIcmp] = useState(true);
  const [name, setName] = useState("Policy matrix test");
  useEffect(() => { if (open) setSegs(segments.map((s) => s.id)); }, [open, segments]);
  const candidates = ["modbus", "s7", "opcua", "enip", "dnp3", "iec104", "bacnet", "mms", "fins", "melsec", "srtp", "hartip", "knx", "fox"].filter((p) => protocols.some((x) => x.name === p));
  const gen = useMutation({
    mutationFn: () => post<{ id: string; connections: number }>("/policy/matrix-scenario", { name, segment_ids: segs, protocols: protos, include_icmp: icmp }),
    onSuccess: (r) => { toast.success(`Created a scenario with ${r.connections} connections.`); onOpenChange(false); onDone(r.id); },
    onError: (e: Error) => toast.error(e.message),
  });
  const pairs = segs.length * (segs.length - 1);
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={<span className="flex items-center gap-2"><Grid3x3 className="size-5" />Generate matrix test</span>} wide
      description="Places a probe and a target device in every segment and tests every direction with read and write operations. Expectations come from the policy."
      footer={<Button variant="primary" onClick={() => gen.mutate()} loading={gen.isPending} disabled={segs.length < 2 || !protos.length}>Create scenario ({pairs * (protos.length + (icmp ? 1 : 0))} connections)</Button>}>
      <div className="space-y-4">
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Segments">
          <div className="flex flex-wrap gap-2">{segments.map((s) => (
            <button key={s.id} onClick={() => setSegs((p) => (p.includes(s.id) ? p.filter((x) => x !== s.id) : [...p, s.id]))}
              className={cn("rounded-lg border px-3 py-1.5 text-sm cursor-pointer", segs.includes(s.id) ? "border-brand-500 bg-brand-500/8" : "border-line text-muted")}>
              {s.name} <span className="text-xs text-muted">{zones.find((z) => z.id === s.zone_id)?.name ?? "no zone"}</span>
            </button>))}</div>
        </Field>
        <Field label="Protocols">
          <div className="flex flex-wrap gap-2">{candidates.map((p) => (
            <button key={p} onClick={() => setProtos((x) => (x.includes(p) ? x.filter((y) => y !== p) : [...x, p]))}
              className={cn("rounded-lg border px-3 py-1.5 text-sm cursor-pointer", protos.includes(p) ? "border-brand-500 bg-brand-500/8" : "border-line text-muted")}>
              {protocols.find((x) => x.name === p)?.display_name}
            </button>))}</div>
        </Field>
        <Switch checked={icmp} onChange={setIcmp} label="Include ping" />
      </div>
    </Dialog>
  );
}
