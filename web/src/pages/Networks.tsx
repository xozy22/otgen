import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, Network, Pencil, Plus, Sparkles, Stethoscope, Trash2, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import {
  Badge, Button, Callout, Card, CardHeader, Dialog, EmptyState, Field, HelpTip, Input, PageHeader, PageLoader, Select,
  Spinner, Table,
} from "@/components/ui";
import { del, get, post, put, queryClient } from "@/lib/api";
import type { NodeT, Segment, Suggestion, Zone } from "@/lib/types";
import { cn } from "@/lib/utils";

const ZONE_COLORS = ["#0d9488", "#6366f1", "#f59e0b", "#ef4444", "#0ea5e9", "#a855f7", "#22c55e", "#64748b"];

function invalidate() {
  queryClient.invalidateQueries({ queryKey: ["segments"] });
  queryClient.invalidateQueries({ queryKey: ["suggestions"] });
  queryClient.invalidateQueries({ queryKey: ["zones"] });
  queryClient.invalidateQueries({ queryKey: ["overview"] });
}

function ZoneDialog({ zone, open, onOpenChange }: { zone: Partial<Zone> | null; open: boolean; onOpenChange: (o: boolean) => void }) {
  const [form, setForm] = useState<Partial<Zone>>({});
  const value = { name: "", color: ZONE_COLORS[0], description: "", ...zone, ...form };
  const save = useMutation({
    mutationFn: () => (zone?.id ? put(`/zones/${zone.id}`, value) : post("/zones", value)),
    onSuccess: () => { invalidate(); onOpenChange(false); setForm({}); },
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({ mutationFn: () => del(`/zones/${zone!.id}`), onSuccess: () => { invalidate(); onOpenChange(false); } });
  return (
    <Dialog open={open} onOpenChange={(o) => { onOpenChange(o); setForm({}); }} title={zone?.id ? "Edit zone" : "New zone"}
      description="Zones group segments by security level (e.g. IEC 62443 zones). Results are summarised per zone pair."
      footer={<>
        {zone?.id && <Button variant="ghost" className="mr-auto text-red-600" onClick={() => remove.mutate()}>Delete</Button>}
        <Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={!value.name}>Save</Button>
      </>}>
      <div className="space-y-4">
        <Field label="Name"><Input value={value.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Cell 1, Level 3 Operations, DMZ" autoFocus /></Field>
        <Field label="Color">
          <div className="flex gap-2">{ZONE_COLORS.map((c) => (
            <button key={c} type="button" onClick={() => setForm({ ...form, color: c })} className={cn("size-7 rounded-full cursor-pointer ring-offset-2 ring-offset-[var(--panel)]", value.color === c && "ring-2 ring-brand-500")} style={{ background: c }} />
          ))}</div>
        </Field>
        <Field label="Description"><Input value={value.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
      </div>
    </Dialog>
  );
}

function SegmentDialog({ segment, open, onOpenChange, zones, nodes }: {
  segment: Partial<Segment> | null; open: boolean; onOpenChange: (o: boolean) => void; zones: Zone[]; nodes: NodeT[];
}) {
  const [form, setForm] = useState<Record<string, any>>({});
  const v: Record<string, any> = { name: "", cidr: "", gateway: "", vlan_id: "", zone_id: "", pool_start: "", pool_end: "", description: "", ...segment, ...form };
  const [attach, setAttach] = useState<Record<string, string>>({});
  const adopted = nodes.filter((n) => n.status === "adopted");
  const save = useMutation({
    mutationFn: async () => {
      const body = { name: v.name, cidr: v.cidr, gateway: v.gateway || null, vlan_id: v.vlan_id ? Number(v.vlan_id) : null,
        zone_id: v.zone_id || null, pool_start: v.pool_start || null, pool_end: v.pool_end || null, description: v.description ?? "" };
      const seg = segment?.id ? await put<Segment>(`/segments/${segment.id}`, body) : await post<Segment>("/segments", body);
      for (const [nodeId, iface] of Object.entries(attach)) {
        if (iface) await post(`/segments/${seg.id}/attachments`, { node_id: nodeId, interface: iface });
      }
      return seg;
    },
    onSuccess: () => { toast.success("Segment saved."); invalidate(); onOpenChange(false); setForm({}); setAttach({}); },
    onError: (e: Error) => toast.error(e.message),
  });
  const existing = (nodeId: string) => segment?.attachments?.find((a) => a.node_id === nodeId)?.interface;
  return (
    <Dialog open={open} onOpenChange={(o) => { onOpenChange(o); setForm({}); setAttach({}); }} title={segment?.id ? "Edit segment" : "New segment"} wide
      description="A segment is a VLAN/subnet behind your firewall. Devices placed here get an address from it."
      footer={<Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={!v.name || !v.cidr}>Save segment</Button>}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name"><Input value={v.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Cell 1" autoFocus /></Field>
        <Field label="Zone"><Select value={v.zone_id} onChange={(x) => setForm({ ...form, zone_id: x })} placeholder="No zone" options={zones.map((z) => ({ value: z.id, label: z.name }))} /></Field>
        <Field label="Network (CIDR)"><Input className="mono" value={v.cidr} onChange={(e) => setForm({ ...form, cidr: e.target.value })} placeholder="10.10.10.0/24" /></Field>
        <Field label="Gateway" hint="Usually the firewall interface in this segment."><Input className="mono" value={v.gateway ?? ""} onChange={(e) => setForm({ ...form, gateway: e.target.value })} placeholder="10.10.10.1" /></Field>
        <Field label="VLAN ID" hint="Leave empty for an untagged network."><Input type="number" value={v.vlan_id ?? ""} onChange={(e) => setForm({ ...form, vlan_id: e.target.value })} placeholder="10" /></Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label={<>Pool start <HelpTip>Optional. Devices get addresses only from this range.</HelpTip></>}><Input className="mono" value={v.pool_start ?? ""} onChange={(e) => setForm({ ...form, pool_start: e.target.value })} placeholder="10.10.10.100" /></Field>
          <Field label="Pool end"><Input className="mono" value={v.pool_end ?? ""} onChange={(e) => setForm({ ...form, pool_end: e.target.value })} placeholder="10.10.10.199" /></Field>
        </div>
      </div>
      <div className="mt-6">
        <div className="text-sm font-medium mb-2">Connected nodes</div>
        {adopted.length === 0 ? <p className="text-sm text-muted">No nodes adopted yet.</p> : (
          <div className="space-y-2">{adopted.map((n) => {
            const testIfs = Object.entries(n.interface_roles).filter(([, r]) => r === "test").map(([i]) => i);
            const ifs = n.interfaces.map((i) => i.name);
            return (
              <div key={n.id} className="flex items-center justify-between gap-3 rounded-lg border border-line px-3 py-2">
                <div className="text-sm"><span className="font-medium">{n.name}</span> <span className="text-muted mono text-xs">{n.mgmt_ip}</span></div>
                <Select className="w-52" value={attach[n.id] ?? existing(n.id) ?? ""} onChange={(x) => setAttach({ ...attach, [n.id]: x })}
                  placeholder="Not connected" options={(testIfs.length ? testIfs : ifs).map((i) => ({ value: i, label: `via ${i}` }))} />
              </div>
            );
          })}</div>
        )}
      </div>
    </Dialog>
  );
}

function SelfTestDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const test = useMutation({ mutationFn: () => post<any[]>("/selftest", {}) });
  useEffect(() => { if (open) test.mutate(); }, [open]); // eslint-disable-line
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Network self-test" wide
      description="Each node places a probe in its segments and pings the gateway. This finds VLAN and bridge problems before you start a test."
      footer={<Button onClick={() => test.mutate()} loading={test.isPending}>Run again</Button>}>
      {test.isPending ? <div className="flex items-center gap-3 py-8 justify-center text-sm text-muted"><Spinner />Testing segments...</div> :
        !test.data?.length ? <p className="text-sm text-muted py-6 text-center">No segment is connected to a node yet.</p> : (
          <div className="space-y-2">{test.data.map((r, i) => (
            <div key={i} className="flex items-start gap-3 rounded-lg border border-line px-3 py-2.5">
              {r.status === "ok" ? <CheckCircle2 className="size-5 text-emerald-600 shrink-0" /> : r.status === "error" ? <XCircle className="size-5 text-red-600 shrink-0" /> : <CircleAlert className="size-5 text-amber-500 shrink-0" />}
              <div className="text-sm"><div className="font-medium">{r.segment_name} <span className="text-muted font-normal">from {r.node_name}</span></div><div className="text-muted">{r.message}</div></div>
            </div>
          ))}</div>
        )}
    </Dialog>
  );
}

export function NetworksPage() {
  const { data: segments, isLoading } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments") });
  const { data: zones } = useQuery({ queryKey: ["zones"], queryFn: () => get<Zone[]>("/zones") });
  const { data: nodes } = useQuery({ queryKey: ["nodes"], queryFn: () => get<NodeT[]>("/nodes") });
  const { data: suggestions } = useQuery({ queryKey: ["suggestions"], queryFn: () => get<Suggestion[]>("/network-suggestions") });
  const [segDialog, setSegDialog] = useState<Partial<Segment> | null>(null);
  const [zoneDialog, setZoneDialog] = useState<Partial<Zone> | null>(null);
  const [selftest, setSelftest] = useState(false);

  const accept = useMutation({
    mutationFn: async (s: Suggestion) => {
      const segId = s.existing_segment_id ?? (await post<Segment>("/segments", { name: s.name, cidr: s.cidr, gateway: s.gateway, vlan_id: s.vlan_id })).id;
      for (const a of s.attach) await post(`/segments/${segId}/attachments`, { node_id: a.node_id, interface: a.interface });
    },
    onSuccess: () => { toast.success("Segment created."); invalidate(); },
    onError: (e: Error) => toast.error(e.message),
  });

  if (isLoading) return <PageLoader />;
  const nodeName = (id: string) => nodes?.find((n) => n.id === id)?.name ?? id;
  const devNodes = (nodes ?? []).some((n) => n.status === "adopted" && n.capabilities.runtime === "local");
  const zoneOf = (id?: string | null) => zones?.find((z) => z.id === id);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <PageHeader title="Networks" description="Zones and segments behind your firewalls, and which node reaches them." icon={<Network className="size-5" />}
        actions={<>
          <Button onClick={() => setSelftest(true)} disabled={!segments?.some((s) => s.attachments.length)}><Stethoscope className="size-4" />Self-test</Button>
          <Button variant="primary" onClick={() => setSegDialog({})}><Plus className="size-4" />New segment</Button>
        </>} />

      {!!suggestions?.length && (
        <Card className="border-brand-500/30">
          <CardHeader title={<span className="flex items-center gap-2"><Sparkles className="size-4 text-brand-600" />Detected networks</span>}
            description="Found by listening on node test interfaces. Check the values and add them with one click." />
          <div className="divide-y divide-line border-t border-line">
            {suggestions.map((s) => (
              <div key={`${s.vlan_id}-${s.cidr}`} className="flex flex-wrap items-center justify-between gap-4 px-5 py-3">
                <div className="text-sm">
                  <div className="font-medium">{s.vlan_id !== null ? `VLAN ${s.vlan_id}` : "Untagged"} - <span className="mono">{s.cidr}</span></div>
                  <div className="text-xs text-muted">
                    Gateway <span className="mono">{s.gateway ?? "unknown"}</span> {s.gateway_vendor && <Badge tone="violet" className="ml-1">{s.gateway_vendor}</Badge>} ({s.gateway_reason}) - {s.hosts_seen} hosts seen - via {s.attach.map((a) => `${a.node_name}/${a.interface}`).join(", ")}
                  </div>
                </div>
                <Button size="sm" variant="primary" onClick={() => accept.mutate(s)} loading={accept.isPending}>{s.existing_segment_id ? "Connect node" : "Add segment"}</Button>
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card>
        <CardHeader title="Zones" description="Optional. Used for the policy matrix (zone to zone)." actions={<Button size="sm" onClick={() => setZoneDialog({})}><Plus className="size-4" />Zone</Button>} />
        <div className="flex flex-wrap gap-2 px-5 pb-4">
          {!zones?.length && <span className="text-sm text-muted">No zones yet.</span>}
          {zones?.map((z) => (
            <button key={z.id} onClick={() => setZoneDialog(z)} className="flex items-center gap-2 rounded-lg border border-line px-3 py-1.5 text-sm hover:bg-panel-2 cursor-pointer">
              <span className="size-2.5 rounded-full" style={{ background: z.color }} />{z.name}
              <span className="text-xs text-muted">{segments?.filter((s) => s.zone_id === z.id).length} segments</span>
            </button>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Segments" />
        {!segments?.length ? (
          <EmptyState icon={<Network className="size-5" />} title="No segments yet"
            description="Run 'Detect networks' on a node to get suggestions, or add a segment by hand."
            action={<Button variant="primary" onClick={() => setSegDialog({})}>Add segment</Button>} />
        ) : (
          <Table>
            <thead><tr><th>Name</th><th>Zone</th><th>VLAN</th><th>Network</th><th>Gateway</th><th>Nodes</th><th /></tr></thead>
            <tbody>
              {segments.map((s) => {
                const z = zoneOf(s.zone_id);
                return (
                  <tr key={s.id}>
                    <td className="font-medium">{s.name}</td>
                    <td>{z ? <span className="flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: z.color }} />{z.name}</span> : <span className="text-muted">-</span>}</td>
                    <td>{s.vlan_id ?? <span className="text-muted">untagged</span>}</td>
                    <td className="mono">{s.cidr}</td>
                    <td className="mono">{s.gateway ?? <span className="text-muted">-</span>}</td>
                    <td>{s.attachments.length ? s.attachments.map((a) => <Badge key={a.id} tone="brand" className="mr-1">{nodeName(a.node_id)} / {a.interface}</Badge>)
                      : devNodes ? <Badge tone="neutral">development node</Badge> : <Badge tone="amber">not connected</Badge>}</td>
                    <td className="text-right whitespace-nowrap">
                      <Button size="icon" variant="ghost" onClick={() => setSegDialog(s)} aria-label="Edit"><Pencil className="size-4" /></Button>
                      <Button size="icon" variant="ghost" onClick={async () => { await del(`/segments/${s.id}`); invalidate(); }} aria-label="Delete"><Trash2 className="size-4" /></Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
      {segments?.some((s) => !s.gateway) && <Callout tone="blue" title="Tip">Segments without a gateway can only talk inside themselves. Set the firewall interface address as gateway to test traffic across zones.</Callout>}

      <SegmentDialog segment={segDialog} open={!!segDialog} onOpenChange={(o) => !o && setSegDialog(null)} zones={zones ?? []} nodes={nodes ?? []} />
      <ZoneDialog zone={zoneDialog} open={!!zoneDialog} onOpenChange={(o) => !o && setZoneDialog(null)} />
      <SelfTestDialog open={selftest} onOpenChange={setSelftest} />
    </div>
  );
}
