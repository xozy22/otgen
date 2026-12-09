import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, Cable, MoreHorizontal, Radar, RefreshCw, Server } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import {
  Badge, Button, Callout, Card, CardHeader, ConfirmDialog, Dialog, EmptyState, Field, Input, Menu, PageLoader, Select,
  StatusDot, Table, Tabs,
} from "@/components/ui";
import { del, get, patch, post, queryClient } from "@/lib/api";
import { useEvent } from "@/lib/events";
import type { NodeT, Segment } from "@/lib/types";
import { ago, fmtDate } from "@/lib/utils";
import { AdoptDialog } from "./Nodes";

export function NodeDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState("interfaces");
  const [rename, setRename] = useState(false);
  const [newName, setNewName] = useState("");
  const [confirm, setConfirm] = useState<null | "remove" | "reboot">(null);
  const [adopt, setAdopt] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const { data: node, isLoading } = useQuery({ queryKey: ["node", id], queryFn: () => get<NodeT>(`/nodes/${id}`), refetchInterval: 10000 });
  const { data: segments } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments") });
  useEvent("discovery", (d) => { if (d.node_id === id) { setDiscovering(false); toast.success("Network discovery finished."); } });

  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => patch(`/nodes/${id}`, body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["node", id] }),
    onError: (e: Error) => toast.error(e.message),
  });
  const discover = useMutation({
    mutationFn: () => post<{ duration_s: number }>(`/nodes/${id}/discover`, { duration_s: 20 }),
    onSuccess: (d) => { setDiscovering(true); setTab("discovery"); toast.info(`Listening on the test interfaces for ${d.duration_s} s...`); },
    onError: (e: Error) => toast.error(e.message),
  });
  const action = useMutation({
    mutationFn: (a: string) => post(`/nodes/${id}/action`, { action: a }),
    onSuccess: () => { toast.success("Command sent."); setConfirm(null); },
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: () => del(`/nodes/${id}`),
    onSuccess: () => { toast.success("Node removed."); navigate("/nodes"); },
  });

  if (isLoading || !node) return <PageLoader />;
  const segName = (sid: string) => segments?.find((s) => s.id === sid)?.name ?? sid;
  const results = node.discovery?.results ?? [];

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <Link to="/nodes" className="inline-flex items-center gap-1 text-sm text-muted hover:text-[var(--text)]"><ArrowLeft className="size-4" />Nodes</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex size-12 items-center justify-center rounded-2xl bg-panel-2"><Server className="size-6 text-muted" /></div>
          <div>
            <h1 className="text-xl font-semibold">{node.name}</h1>
            <div className="flex flex-wrap items-center gap-2 text-sm text-muted">
              <StatusDot status={node.online ? "online" : node.status === "pending" ? "pending" : "offline"} pulse={node.online} />
              {node.online ? "Online" : node.status === "pending" ? "Waiting for adoption" : `Offline, last seen ${ago(node.last_seen)}`}
              <span>-</span><span className="mono">{node.mgmt_ip}</span><span>-</span><span>{node.hostname}</span>
            </div>
          </div>
        </div>
        <div className="flex gap-2">
          {node.status === "pending" && <Button variant="primary" onClick={() => setAdopt(true)}>Adopt</Button>}
          <Button variant="primary" onClick={() => discover.mutate()} loading={discover.isPending || discovering} disabled={!node.online}>
            <Radar className="size-4" />{discovering ? "Detecting..." : "Detect networks"}
          </Button>
          <Menu trigger={<Button variant="outline" size="icon" aria-label="More"><MoreHorizontal className="size-4" /></Button>} items={[
            { label: "Rename", onSelect: () => { setNewName(node.name); setRename(true); } },
            { label: "Restart agent", onSelect: () => action.mutate("restart_agent"), disabled: !node.online },
            { label: "Update agent", onSelect: () => action.mutate("update"), disabled: !node.online },
            { label: "Reboot node", onSelect: () => setConfirm("reboot"), disabled: !node.online },
            "sep",
            { label: "Remove node", danger: true, onSelect: () => setConfirm("remove") },
          ]} />
        </div>
      </div>

      {node.capabilities.runtime === "local" && (
        <Callout tone="amber" title="Development mode">This node runs without network namespaces (e.g. on Windows or without root). Devices share the host network stack. Use the Linux node appliance for real tests.</Callout>
      )}

      <div className="grid gap-4 grid-cols-2 md:grid-cols-4">
        <Card className="p-4"><div className="text-xs text-muted">Operating system</div><div className="font-medium text-sm mt-1">{node.capabilities.os}</div><div className="text-xs text-muted">{node.capabilities.arch}</div></Card>
        <Card className="p-4"><div className="text-xs text-muted">Resources</div><div className="font-medium text-sm mt-1">{node.capabilities.cpu_count} CPU - {Math.round((node.capabilities.memory_mb ?? 0) / 1024)} GB</div><div className="text-xs text-muted">CPU {Math.round(node.stats.cpu_percent ?? 0)} % - RAM {Math.round(node.stats.memory_percent ?? 0)} %</div></Card>
        <Card className="p-4"><div className="text-xs text-muted">Simulated devices</div><div className="font-medium text-sm mt-1">{node.stats.endpoints ?? 0}</div><div className="text-xs text-muted">{(node.stats.active_runs ?? []).length} active run(s)</div></Card>
        <Card className="p-4"><div className="text-xs text-muted">Agent</div><div className="font-medium text-sm mt-1">v{node.agent_version}</div><div className="text-xs text-muted">adopted {fmtDate(node.adopted_at)}</div></Card>
      </div>

      <Tabs value={tab} onValueChange={setTab} tabs={[
        { value: "interfaces", label: "Interfaces", count: node.interfaces.length },
        { value: "discovery", label: "Detected networks" },
        { value: "segments", label: "Segments", count: node.attachments?.length ?? 0 },
        { value: "settings", label: "Settings" },
      ]} />

      {tab === "interfaces" && (
        <Card>
          <CardHeader title="Network interfaces" description="Mark the interfaces connected to your test networks as 'test'. The management interface carries only control traffic." />
          <Table>
            <thead><tr><th>Interface</th><th>MAC</th><th>Addresses</th><th>Link</th><th>Usage</th></tr></thead>
            <tbody>
              {node.interfaces.map((i) => (
                <tr key={i.name}>
                  <td className="font-medium mono">{i.name}</td>
                  <td className="mono text-muted">{i.mac}</td>
                  <td className="mono text-muted">{i.ipv4.join(", ") || "-"}</td>
                  <td>{i.is_up ? <Badge tone="green" dot>up{i.speed_mbps ? ` ${i.speed_mbps} Mbit/s` : ""}</Badge> : <Badge tone="red" dot>down</Badge>}</td>
                  <td className="w-44">
                    <Select value={node.interface_roles[i.name] ?? "unused"} onChange={(v) => update.mutate({ interface_roles: { [i.name]: v } })}
                      options={[{ value: "test", label: "Test traffic" }, { value: "management", label: "Management" }, { value: "unused", label: "Not used" }]} />
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}

      {tab === "discovery" && (
        <Card>
          <CardHeader title="Detected networks" description={node.discovery?.at ? `Last scan ${ago(node.discovery.at)}. Accept suggestions on the Networks page.` : "Click 'Detect networks' to listen on the test interfaces."}
            actions={<Link to="/networks"><Button size="sm" variant="outline">Open Networks</Button></Link>} />
          {results.length === 0 ? (
            <EmptyState icon={<Radar className="size-5" />} title="No scan yet" description="otgen listens passively for VLAN tags, ARP, DHCP and LLDP to suggest your segments." className="py-8"
              action={<Button variant="primary" onClick={() => discover.mutate()} disabled={!node.online} loading={discovering}>Detect networks</Button>} />
          ) : (
            <div className="space-y-4 px-5 pb-5">
              {results.map((r) => (
                <div key={r.interface} className="rounded-xl border border-line">
                  <div className="flex items-center gap-2 border-b border-line px-4 py-2.5 text-sm font-medium"><Cable className="size-4 text-muted" />{r.interface}
                    {r.lldp.map((l, i) => <Badge key={i} tone="violet">LLDP: {l.system_name ?? l.chassis_id} port {l.port_description ?? l.port_id}</Badge>)}
                  </div>
                  {r.error ? <div className="p-4 text-sm text-amber-600">{r.error}</div> :
                    r.vlans.length === 0 ? <div className="p-4 text-sm text-muted">No traffic seen in {Math.round(r.duration_s)} s. Generate some traffic on the network (e.g. ping the firewall) and scan again.</div> : (
                      <Table>
                        <thead><tr><th>VLAN</th><th>Frames</th><th>Hosts seen</th><th>DHCP server</th></tr></thead>
                        <tbody>
                          {r.vlans.map((v) => (
                            <tr key={String(v.vlan_id)}>
                              <td>{v.vlan_id ?? <span className="text-muted">untagged</span>}</td>
                              <td>{v.frames}</td>
                              <td className="mono text-xs">{Object.keys(v.hosts).slice(0, 6).join(", ") || "-"}{Object.keys(v.hosts).length > 6 && ` +${Object.keys(v.hosts).length - 6}`}</td>
                              <td className="mono text-xs">{v.dhcp_server ?? "-"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </Table>
                    )}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "segments" && (
        <Card>
          <CardHeader title="Connected segments" description="Segments this node can place devices in." actions={<Link to="/networks"><Button size="sm" variant="outline">Manage</Button></Link>} />
          {!node.attachments?.length ? <EmptyState title="Not connected to any segment" description="Connect segments on the Networks page." className="py-8" /> : (
            <Table>
              <thead><tr><th>Segment</th><th>Interface</th><th>Mode</th></tr></thead>
              <tbody>{node.attachments.map((a) => <tr key={a.id}><td>{segName(a.segment_id)}</td><td className="mono">{a.interface}</td><td>{a.mode}</td></tr>)}</tbody>
            </Table>
          )}
        </Card>
      )}

      {tab === "settings" && (
        <Card className="p-5 space-y-4 max-w-xl">
          <Field label="Log level" hint="Applied immediately on the node.">
            <Select value={node.log_level} onChange={(v) => update.mutate({ log_level: v })}
              options={["DEBUG", "INFO", "WARNING", "ERROR"].map((l) => ({ value: l, label: l }))} />
          </Field>
          <Field label="Labels" hint="Comma separated key=value pairs, e.g. site=hall-a. Used to pin devices to nodes.">
            <Input defaultValue={Object.entries(node.labels).map(([k, v]) => `${k}=${v}`).join(", ")}
              onBlur={(e) => update.mutate({ labels: Object.fromEntries(e.target.value.split(",").map((x) => x.trim()).filter((x) => x.includes("=")).map((x) => x.split("=").map((y) => y.trim()))) })} />
          </Field>
          <div className="text-xs text-muted flex items-center gap-1"><RefreshCw className="size-3" />Node ID <span className="mono">{node.id}</span></div>
        </Card>
      )}

      <Dialog open={rename} onOpenChange={setRename} title="Rename node" footer={<Button variant="primary" onClick={() => { update.mutate({ name: newName }); setRename(false); }}>Save</Button>}>
        <Field label="Name"><Input value={newName} onChange={(e) => setNewName(e.target.value)} autoFocus /></Field>
      </Dialog>
      <ConfirmDialog open={confirm === "remove"} onOpenChange={() => setConfirm(null)} title="Remove node" danger confirmLabel="Remove"
        message="The node is disconnected and its certificate is revoked. If it is still running, it shows up again as a new node waiting for adoption."
        onConfirm={() => remove.mutate()} loading={remove.isPending} />
      <ConfirmDialog open={confirm === "reboot"} onOpenChange={() => setConfirm(null)} title="Reboot node" confirmLabel="Reboot"
        message="Running traffic on this node stops. The node reconnects automatically after the reboot." onConfirm={() => action.mutate("reboot")} />
      <AdoptDialog node={node} open={adopt} onOpenChange={setAdopt} />
    </div>
  );
}
