import { useMutation, useQuery } from "@tanstack/react-query";
import { Cpu, HardDrive, Plus, Server, ShieldQuestion } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { Badge, Button, Callout, Card, Dialog, EmptyState, Field, Input, PageHeader, PageLoader, StatusDot } from "@/components/ui";
import { get, post, queryClient } from "@/lib/api";
import type { NodeT } from "@/lib/types";
import { ago } from "@/lib/utils";
import { can, useMe } from "@/components/Layout";
import { AddNodeDialog } from "./AddNode";

export function AdoptDialog({ node, open, onOpenChange }: { node: NodeT | null; open: boolean; onOpenChange: (o: boolean) => void }) {
  const [name, setName] = useState("");
  const adopt = useMutation({
    mutationFn: () => post(`/nodes/${node!.id}/adopt`, { name: name || node!.hostname }),
    onSuccess: () => {
      toast.success(`Node '${name || node!.hostname}' adopted.`);
      queryClient.invalidateQueries({ queryKey: ["nodes"] });
      onOpenChange(false);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const reject = useMutation({
    mutationFn: () => post(`/nodes/${node!.id}/reject`),
    onSuccess: () => { toast.success("Node rejected."); onOpenChange(false); },
  });
  if (!node) return null;
  return (
    <Dialog open={open} onOpenChange={(o) => { onOpenChange(o); setName(""); }} title="Adopt node"
      description="Compare the pairing code with the code shown on the node's console before adopting it."
      footer={<>
        <Button variant="ghost" onClick={() => reject.mutate()} loading={reject.isPending}>Reject</Button>
        <Button variant="primary" onClick={() => adopt.mutate()} loading={adopt.isPending}>Adopt node</Button>
      </>}>
      <div className="space-y-4">
        <div className="rounded-xl border border-line bg-panel-2/50 p-4 text-center">
          <div className="text-xs uppercase tracking-wider text-muted">Pairing code</div>
          <div className="mt-1 text-3xl font-semibold tracking-[0.2em] mono">{node.pairing_code}</div>
          <div className="mt-2 text-xs text-muted">{node.hostname} - {node.mgmt_ip} - {node.capabilities.os}</div>
        </div>
        <Field label="Name" hint="A short name that helps you recognise the node, e.g. 'node-cell1'.">
          <Input placeholder={node.hostname} value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </Field>
      </div>
    </Dialog>
  );
}

function NodeCard({ node }: { node: NodeT }) {
  const testIfs = Object.entries(node.interface_roles).filter(([, r]) => r === "test").map(([i]) => i);
  return (
    <Link to={`/nodes/${node.id}`}>
      <Card className="p-4 hover:border-brand-500/50 hover:shadow-md transition h-full">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex size-10 items-center justify-center rounded-xl bg-panel-2"><Server className="size-5 text-muted" /></div>
            <div className="min-w-0">
              <div className="font-semibold truncate">{node.name}</div>
              <div className="text-xs text-muted mono">{node.mgmt_ip ?? "-"}</div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <StatusDot status={node.online ? "online" : "offline"} pulse={node.online} />
            {node.online ? "Online" : `Offline - ${ago(node.last_seen)}`}
          </div>
        </div>
        <div className="mt-4 grid grid-cols-3 gap-2 text-xs">
          <div className="rounded-lg bg-panel-2/60 p-2"><div className="text-muted">Devices</div><div className="font-semibold text-sm">{node.stats.endpoints ?? 0}</div></div>
          <div className="rounded-lg bg-panel-2/60 p-2"><div className="text-muted flex items-center gap-1"><Cpu className="size-3" />CPU</div><div className="font-semibold text-sm">{node.online ? `${Math.round(node.stats.cpu_percent ?? 0)} %` : "-"}</div></div>
          <div className="rounded-lg bg-panel-2/60 p-2"><div className="text-muted flex items-center gap-1"><HardDrive className="size-3" />RAM</div><div className="font-semibold text-sm">{node.online ? `${Math.round(node.stats.memory_percent ?? 0)} %` : "-"}</div></div>
        </div>
        <div className="mt-3 flex flex-wrap gap-1.5">
          {node.capabilities.runtime === "local" && <Badge tone="amber">development mode</Badge>}
          {testIfs.length ? testIfs.map((i) => <Badge key={i} tone="brand">{i}</Badge>) : <Badge tone="amber">no test interface</Badge>}
          <Badge>v{node.agent_version}</Badge>
        </div>
      </Card>
    </Link>
  );
}

export function NodesPage() {
  const { data: me } = useMe();
  const { data, isLoading } = useQuery({ queryKey: ["nodes"], queryFn: () => get<NodeT[]>("/nodes"), refetchInterval: 15000 });
  const [adopting, setAdopting] = useState<NodeT | null>(null);
  const [help, setHelp] = useState(false);
  if (isLoading) return <PageLoader />;
  const pending = (data ?? []).filter((n) => n.status === "pending");
  const adopted = (data ?? []).filter((n) => n.status === "adopted");
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Nodes" description="Hosts that run simulated devices. Nodes appear here automatically when they start."
        icon={<Server className="size-5" />} actions={<Button onClick={() => setHelp(true)}><Plus className="size-4" />Add node</Button>} />
      {pending.length > 0 && (
        <div className="space-y-2 mb-6">
          {pending.map((n) => (
            <Callout key={n.id} tone="amber" title={<>New node discovered: <span className="mono">{n.hostname}</span> ({n.mgmt_ip})</>}
              action={<Button variant="primary" size="sm" disabled={!can(me, "admin")} onClick={() => setAdopting(n)}>Adopt</Button>}>
              Pairing code <b className="mono">{n.pairing_code}</b> - compare it with the node console, then adopt.
            </Callout>
          ))}
        </div>
      )}
      {adopted.length === 0 && pending.length === 0 ? (
        <Card>
          <EmptyState icon={<ShieldQuestion className="size-5" />} title="Waiting for the first node"
            description="Create a node VM from this controller - for Proxmox with a single command. It finds this controller by itself and appears here within a minute."
            action={<Button variant="primary" onClick={() => setHelp(true)}><Plus className="size-4" />Add node</Button>} />
        </Card>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {adopted.map((n) => <NodeCard key={n.id} node={n} />)}
        </div>
      )}
      <AdoptDialog node={adopting} open={!!adopting} onOpenChange={(o) => !o && setAdopting(null)} />
      <AddNodeDialog open={help} onOpenChange={setHelp} existingNames={(data ?? []).map((n) => n.name)} />
    </div>
  );
}

