import { useQuery } from "@tanstack/react-query";
import {
  Background, BaseEdge, Controls, EdgeLabelRenderer, Handle, MarkerType, Position, ReactFlow,
  type Edge, type EdgeProps, type Node, type NodeProps,
} from "@xyflow/react";
import { Activity, Bot, Box, Lock, Network, Plug, RefreshCw, Server, Shield, Waypoints } from "lucide-react";
import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { Badge, Button, EmptyState, PageHeader, PageLoader } from "@/components/ui";
import { get } from "@/lib/api";
import { ago, cn } from "@/lib/utils";

// ------------------------------------------------------------------------------------------- data
interface TopoNode {
  id: string; name: string; status: "adopted" | "pending" | "rejected"; online: boolean; connected: boolean; mgmt_ip?: string | null;
  agent_version: string; runtime?: string | null; test_interfaces: string[]; last_seen?: string | null; active_runs: string[];
  trusts_ca: boolean; stats: { cpu_percent?: number; memory_percent?: number; endpoints?: number };
}
interface TopoIntegration {
  id: string; kind: string; name: string; enabled: boolean; host?: string | null; ok?: boolean | null; error?: string | null;
  checked_at?: number | null; model?: string | null; version?: string | null; hostname?: string | null; trunk_interface?: string | null;
  interfaces: number;
}
interface TopoSegment {
  id: string; name: string; zone_id?: string | null; vlan_id?: number | null; cidr: string; gateway?: string | null;
  gateway_on?: { integration_id: string; interface?: string | null } | null;
  attachments: { node_id: string; interface: string; mode: string }[];
}
interface TopologyData {
  controller: {
    name: string; address?: string | null; version: string; https: boolean; tls_mode: "ca" | "legacy" | "off"; mcp_enabled: boolean;
    mcp_auth?: string | null; active_runs: string[]; syslog: { port?: number | null; received?: number; parsed?: number; last_at?: number | null };
  };
  integrations: TopoIntegration[]; nodes: TopoNode[]; zones: { id: string; name: string; color: string }[]; segments: TopoSegment[];
}

// ------------------------------------------------------------------------------------------- layout
const W = { controller: 280, node: 230, segment: 210, firewall: 260, gap: 40, segGap: 16, zonePad: 16, zoneHead: 34 };
const ROW = { controller: 0, nodes: 210, zones: 470 };
const SEG_H = 128;
const NODE_COLORS = { online: "#10b981", offline: "#ef4444", pending: "#f59e0b" };

function nodeState(n: TopoNode): keyof typeof NODE_COLORS {
  if (n.status === "pending") return "pending";
  return n.online ? "online" : "offline";
}

function rowStart(count: number, width: number, gap: number, total: number) {
  const row = count * width + Math.max(0, count - 1) * gap;
  return (total - row) / 2;
}

function minVlan(segs: TopoSegment[]) {
  return Math.min(...segs.map((s) => s.vlan_id ?? 9999));
}

function build(data: TopologyData) {
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  // zones (with their segments) side by side; segments without zone collect in "No zone"
  const groups = [...data.zones.map((z) => ({ id: z.id, name: z.name, color: z.color })), { id: "", name: "No zone", color: "#94a3b8" }]
    .map((g) => ({ ...g, segments: data.segments.filter((s) => (s.zone_id ?? "") === g.id) }))
    .filter((g) => g.segments.length > 0)
    .sort((a, b) => minVlan(a.segments) - minVlan(b.segments));
  const groupWidth = (n: number) => n * W.segment + (n - 1) * W.segGap + 2 * W.zonePad;
  const zonesWidth = groups.reduce((sum, g, i) => sum + groupWidth(g.segments.length) + (i ? W.gap : 0), 0);
  const nodesWidth = data.nodes.length * W.node + Math.max(0, data.nodes.length - 1) * W.gap;
  const firewalls = data.integrations;
  const fwWidth = firewalls.length * W.firewall + Math.max(0, firewalls.length - 1) * 80;
  const total = Math.max(zonesWidth, nodesWidth, fwWidth, W.controller);
  // a VLAN card grows with the nodes listed on it (one line each)
  const segH = SEG_H - 24 + 22 * Math.max(1, ...data.segments.map((s) => s.attachments.length));
  const zoneHeight = W.zoneHead + segH + W.zonePad;
  const fwRow = ROW.zones + (groups.length ? zoneHeight : 0) + 150;

  nodes.push({ id: "controller", type: "controller", position: { x: (total - W.controller) / 2, y: ROW.controller }, data: { c: data.controller } });

  let x = rowStart(data.nodes.length, W.node, W.gap, total);
  for (const n of data.nodes) {
    nodes.push({ id: `node:${n.id}`, type: "agent", position: { x, y: ROW.nodes }, data: { n } });
    const state = nodeState(n);
    edges.push({
      id: `wss:${n.id}`, source: `node:${n.id}`, target: "controller", sourceHandle: "top-s", targetHandle: "bottom", type: "smoothstep",
      animated: state === "online",
      label: state === "online" ? "WSS 8443" : state === "pending" ? "waiting for adoption" : "disconnected",
      style: { stroke: NODE_COLORS[state], strokeWidth: 2, strokeDasharray: state === "online" ? undefined : "6 4" },
      labelStyle: { fontSize: 10, fill: "var(--muted)" }, labelBgStyle: { fill: "var(--panel)" }, labelBgPadding: [4, 2],
    });
    x += W.node + W.gap;
  }

  x = (total - zonesWidth) / 2;
  for (const g of groups) {
    const gw = groupWidth(g.segments.length);
    nodes.push({ id: `zone:${g.id || "none"}`, type: "zone", position: { x, y: ROW.zones }, data: { name: g.name, color: g.color, count: g.segments.length },
      style: { width: gw, height: zoneHeight }, selectable: false, zIndex: -1 });
    g.segments.forEach((s, i) => {
      nodes.push({ id: `seg:${s.id}`, type: "segment", position: { x: x + W.zonePad + i * (W.segment + W.segGap), y: ROW.zones + W.zoneHead }, data: { s, color: g.color, nodes: data.nodes, firewalls: data.integrations }, style: { height: segH } });
      for (const a of s.attachments) {
        const n = data.nodes.find((m) => m.id === a.node_id);
        if (!n) continue;
        const state = nodeState(n);
        edges.push({
          id: `att:${s.id}:${a.node_id}`, source: `node:${a.node_id}`, target: `seg:${s.id}`, sourceHandle: "bottom-s", targetHandle: "top",
          type: "default",
          style: { stroke: state === "online" ? "#14b8a6" : "#94a3b8", strokeWidth: 1.5, strokeDasharray: state === "online" ? undefined : "4 4", opacity: 0.8 },
        });
      }
      if (s.gateway_on) {
        edges.push({
          id: `gw:${s.id}`, source: `seg:${s.id}`, target: `int:${s.gateway_on.integration_id}`, sourceHandle: "bottom-s", targetHandle: "top",
          type: "default",
          style: { stroke: g.color, strokeWidth: 1.5, opacity: 0.85 }, markerEnd: { type: MarkerType.ArrowClosed, color: g.color, width: 14, height: 14 },
        });
      }
    });
    x += gw + W.gap;
  }

  x = rowStart(firewalls.length, W.firewall, 80, total);
  for (const f of firewalls) {
    nodes.push({ id: `int:${f.id}`, type: "firewall", position: { x, y: fwRow }, data: { f, syslog: data.controller.syslog } });
    const ok = f.enabled && f.ok !== false;
    edges.push({
      id: `api:${f.id}`, source: "controller", target: `int:${f.id}`, sourceHandle: "right-s", targetHandle: "right", type: "side",
      data: { x: total + 60, label: f.kind === "fortigate" ? "REST API · Syslog UDP 514" : "Logs", color: !f.enabled ? "#94a3b8" : ok ? "#6366f1" : "#ef4444" },
    });
    x += W.firewall + 80;
  }
  return { nodes, edges };
}

// ------------------------------------------------------------------------------------------- node cards
const hidden = { opacity: 0, width: 6, height: 6, minWidth: 0, minHeight: 0, border: 0 };

function Handles() {
  return (
    <>
      <Handle id="top" type="target" position={Position.Top} style={hidden} />
      <Handle id="top-s" type="source" position={Position.Top} style={hidden} />
      <Handle id="bottom-s" type="source" position={Position.Bottom} style={hidden} />
      <Handle id="bottom" type="target" position={Position.Bottom} style={hidden} />
      <Handle id="right-s" type="source" position={Position.Right} style={hidden} />
      <Handle id="right" type="target" position={Position.Right} style={hidden} />
    </>
  );
}

function Dot({ tone }: { tone: "green" | "red" | "amber" | "grey" }) {
  const c = { green: "bg-emerald-500", red: "bg-red-500", amber: "bg-amber-500", grey: "bg-slate-400" }[tone];
  return <span className={cn("inline-block size-2 rounded-full", c, tone === "green" && "shadow-[0_0_0_3px] shadow-emerald-500/20")} />;
}

function ControllerCard({ data }: NodeProps<Node<{ c: TopologyData["controller"] }>>) {
  const c = data.c;
  return (
    <div className="w-[280px] rounded-xl border-2 border-brand-500/60 bg-panel shadow-md cursor-pointer">
      <Handles />
      <div className="flex items-center gap-3 p-3">
        <div className="flex size-10 items-center justify-center rounded-lg bg-brand-500/10"><Server className="size-5 text-brand-600" /></div>
        <div className="min-w-0 flex-1">
          <div className="font-semibold truncate">{c.name} controller</div>
          <div className="text-[11px] text-muted mono truncate">{c.address ?? "address not set"}</div>
        </div>
        <Dot tone="green" />
      </div>
      <div className="flex flex-wrap gap-1 border-t border-line px-3 py-2 text-[10px]">
        <span className="rounded bg-panel-2 px-1.5 py-0.5">v{c.version}</span>
        <span className="rounded bg-panel-2 px-1.5 py-0.5 flex items-center gap-1"><Lock className="size-3" />{c.tls_mode === "ca" ? "own CA" : c.tls_mode === "legacy" ? "switching to CA" : "no HTTPS"}</span>
        <span className={cn("rounded px-1.5 py-0.5 flex items-center gap-1", c.mcp_enabled ? "bg-brand-500/10 text-brand-700 dark:text-brand-300" : "bg-panel-2 text-muted")}><Bot className="size-3" />MCP {c.mcp_enabled ? "on" : "off"}</span>
        {c.active_runs.length > 0 && <span className="rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300 flex items-center gap-1"><Activity className="size-3" />{c.active_runs.length} run{c.active_runs.length > 1 ? "s" : ""}</span>}
      </div>
    </div>
  );
}

function AgentCard({ data }: NodeProps<Node<{ n: TopoNode }>>) {
  const n = data.n;
  const state = nodeState(n);
  return (
    <div className={cn("w-[230px] rounded-xl border bg-panel shadow-sm cursor-pointer", state === "offline" ? "border-red-500/50" : state === "pending" ? "border-amber-500/60" : "border-line")}>
      <Handles />
      <div className="h-1 rounded-t-xl" style={{ background: NODE_COLORS[state] }} />
      <div className="flex items-start gap-2.5 p-2.5">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-panel-2"><Box className="size-[18px] text-muted" /></div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5"><span className="truncate text-[13px] font-semibold">{n.name}</span><Dot tone={state === "online" ? "green" : state === "pending" ? "amber" : "red"} /></div>
          <div className="text-[11px] mono text-muted truncate">{n.mgmt_ip ?? "-"}</div>
          <div className="text-[10px] text-muted truncate">{state === "online" ? `agent ${n.agent_version}${n.runtime ? ` · ${n.runtime}` : ""}` : state === "pending" ? "waiting for adoption" : `offline · seen ${ago(n.last_seen)}`}</div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1 border-t border-line px-2.5 py-1.5 text-[10px]">
        {n.test_interfaces.map((i) => <span key={i} className="rounded bg-panel-2 px-1.5 py-0.5 mono">{i}</span>)}
        {state === "online" && n.stats.cpu_percent != null && <span className="text-muted tabular-nums">CPU {Math.round(n.stats.cpu_percent)}%</span>}
        {n.active_runs.length > 0 && <span className="ml-auto rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300 tabular-nums">{n.stats.endpoints ?? 0} devices</span>}
      </div>
    </div>
  );
}

function ZoneBox({ data }: NodeProps<Node<{ name: string; color: string; count: number }>>) {
  return (
    <div className="h-full w-full rounded-2xl border-2 border-dashed" style={{ borderColor: `${data.color}88`, background: `${data.color}12` }}>
      <div className="flex items-center gap-2 px-4 pt-2.5 text-xs font-semibold">
        <span className="size-2.5 rounded-full" style={{ background: data.color }} />{data.name}
        <span className="font-normal text-muted">{data.count} segment{data.count > 1 ? "s" : ""}</span>
      </div>
    </div>
  );
}

function SegmentCard({ data }: NodeProps<Node<{ s: TopoSegment; color: string; nodes: TopoNode[]; firewalls: TopoIntegration[] }>>) {
  const s = data.s;
  const fw = s.gateway_on ? data.firewalls.find((f) => f.id === s.gateway_on!.integration_id) : null;
  return (
    <div className="h-full w-[210px] rounded-lg border border-line bg-panel shadow-sm cursor-pointer" style={{ borderLeft: `4px solid ${data.color}` }}>
      <Handles />
      <div className="px-2.5 py-2">
        <div className="flex items-center gap-1.5">
          <Network className="size-3.5 text-muted shrink-0" />
          <span className="truncate text-[12px] font-semibold">{s.vlan_id != null ? `VLAN ${s.vlan_id}` : "untagged"}</span>
          {!s.attachments.length && <Badge tone="amber" className="ml-auto !text-[9px] !px-1">no node</Badge>}
        </div>
        <div className="truncate text-[11px] text-muted">{s.name}</div>
        <div className="mt-1 text-[11px] mono">{s.cidr}</div>
        <div className="text-[10px] text-muted truncate"><span className="mono">gw {s.gateway ?? "-"}</span>{fw && <> on <b>{fw.name}</b> <span className="mono">{s.gateway_on!.interface}</span></>}</div>
      </div>
      <div className="flex flex-wrap gap-1 border-t border-line px-2.5 py-1.5 text-[10px]">
        {s.attachments.map((a) => {
          const n = data.nodes.find((m) => m.id === a.node_id);
          const state = n ? nodeState(n) : "offline";
          return <span key={a.node_id} className="flex items-center gap-1 rounded bg-panel-2 px-1.5 py-0.5"><Dot tone={state === "online" ? "green" : state === "pending" ? "amber" : "red"} />{n?.name ?? a.node_id}<span className="mono text-muted">{a.interface}</span></span>;
        })}
        {!s.attachments.length && <span className="text-muted">no node reaches this segment</span>}
      </div>
    </div>
  );
}

function FirewallCard({ data }: NodeProps<Node<{ f: TopoIntegration; syslog: TopologyData["controller"]["syslog"] }>>) {
  const f = data.f;
  const tone = !f.enabled ? "grey" : f.ok === false ? "red" : f.ok ? "green" : "grey";
  const Icon = f.kind === "fortigate" ? Shield : Plug;
  return (
    <div className={cn("w-[260px] rounded-xl border bg-panel shadow-sm cursor-pointer", tone === "red" ? "border-red-500/50" : "border-line")}>
      <Handles />
      <div className="flex items-start gap-2.5 p-2.5">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-red-500/10"><Icon className="size-[18px] text-red-600" /></div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5"><span className="truncate text-[13px] font-semibold">{f.name}</span><Dot tone={tone} /></div>
          <div className="text-[11px] mono text-muted truncate">{f.host ?? f.kind}</div>
          <div className="text-[10px] text-muted truncate">{f.ok === false ? (f.error ?? "not reachable") : [f.model, f.version].filter(Boolean).join(" · ") || (f.enabled ? "not checked yet" : "disabled")}</div>
        </div>
      </div>
      <div className="flex flex-wrap gap-1 border-t border-line px-2.5 py-1.5 text-[10px]">
        {f.trunk_interface && <span className="rounded bg-panel-2 px-1.5 py-0.5">trunk <span className="mono">{f.trunk_interface}</span></span>}
        {f.interfaces > 0 && <span className="rounded bg-panel-2 px-1.5 py-0.5">{f.interfaces} interfaces</span>}
        {f.kind === "fortigate" && <span className="rounded bg-panel-2 px-1.5 py-0.5 tabular-nums">{(data.syslog.received ?? 0).toLocaleString()} log lines</span>}
      </div>
    </div>
  );
}

/** Controller -> integration: around the right side of the map, so it does not cross nodes and segments. */
function SideEdge({ id, sourceX, sourceY, targetX, targetY, data }: EdgeProps<Edge<{ x: number; label: string; color: string }>>) {
  const xr = Math.max(data!.x, sourceX + 40, targetX + 40);
  const r = 14;
  const path = `M ${sourceX} ${sourceY} L ${xr - r} ${sourceY} Q ${xr} ${sourceY} ${xr} ${sourceY + r} L ${xr} ${targetY - r} Q ${xr} ${targetY} ${xr - r} ${targetY} L ${targetX} ${targetY}`;
  return (
    <>
      <BaseEdge id={id} path={path} style={{ stroke: data!.color, strokeWidth: 2, strokeDasharray: "8 5" }} />
      <EdgeLabelRenderer>
        <div style={{ transform: `translate(-50%, -50%) translate(${xr}px,${(sourceY + targetY) / 2}px)` }}
          className="absolute rounded-md border border-line bg-panel px-1.5 py-0.5 text-[10px] font-medium shadow-sm [writing-mode:vertical-rl] rotate-180">
          {data!.label}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const nodeTypes = { controller: ControllerCard, agent: AgentCard, zone: ZoneBox, segment: SegmentCard, firewall: FirewallCard };
const edgeTypes = { side: SideEdge };

// ------------------------------------------------------------------------------------------- page
export function TopologyPage() {
  const navigate = useNavigate();
  const { data, isLoading, isFetching, refetch, dataUpdatedAt } = useQuery({
    queryKey: ["topology"], queryFn: () => get<TopologyData>("/topology"), refetchInterval: 10000,
  });
  const graph = useMemo(() => (data ? build(data) : { nodes: [], edges: [] }), [data]);
  if (isLoading || !data) return <PageLoader />;
  const online = data.nodes.filter((n) => n.status === "adopted" && n.online).length;
  const adopted = data.nodes.filter((n) => n.status === "adopted").length;
  const empty = !data.nodes.length && !data.segments.length && !data.integrations.length;

  return (
    <div className="flex h-full flex-col">
      <div className="px-6 pt-6">
        <PageHeader title="Topology" icon={<Waypoints className="size-5" />}
          description="Controller, nodes, networks and firewalls as they are right now - updates by itself."
          actions={<Button onClick={() => refetch()} loading={isFetching}><RefreshCw className="size-4" />Refresh</Button>} />
        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted">
          <span><b className="text-[var(--text)]">{online} / {adopted}</b> nodes online</span>
          <span><b className="text-[var(--text)]">{data.segments.length}</b> segments in <b className="text-[var(--text)]">{data.zones.length}</b> zones</span>
          <span className="flex items-center gap-1.5"><span className="h-0.5 w-5 bg-emerald-500" />control channel (WSS)</span>
          <span className="flex items-center gap-1.5"><span className="h-0.5 w-5 bg-teal-500" />node interface in segment</span>
          <span className="flex items-center gap-1.5"><span className="h-0.5 w-5 bg-slate-400" />segment gateway on firewall</span>
          <span className="flex items-center gap-1.5"><span className="h-0.5 w-5 border-t-2 border-dashed border-indigo-500" />REST API / syslog</span>
          <span className="ml-auto">updated {new Date(dataUpdatedAt).toLocaleTimeString()}</span>
        </div>
      </div>
      <div className="m-6 mt-3 flex-1 min-h-[480px] rounded-xl border border-line bg-panel overflow-hidden">
        {empty ? (
          <EmptyState icon={<Waypoints className="size-5" />} title="Nothing to show yet" description="Add a node and a segment - they appear here with their connections."
            action={<Button variant="primary" onClick={() => navigate("/nodes")}>Add a node</Button>} />
        ) : (
          <ReactFlow nodes={graph.nodes} edges={graph.edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes}
            nodesDraggable={false} nodesConnectable={false} elementsSelectable={false} fitView fitViewOptions={{ padding: 0.12 }}
            minZoom={0.2} maxZoom={1.6} proOptions={{ hideAttribution: true }}
            onNodeClick={(_, n) => {
              if (n.id === "controller") navigate("/settings");
              else if (n.id.startsWith("node:")) navigate(`/nodes/${n.id.slice(5)}`);
              else if (n.id.startsWith("seg:") || n.id.startsWith("zone:")) navigate("/networks");
              else if (n.id.startsWith("int:")) navigate("/integrations");
            }}>
            <Background gap={20} size={1.2} color="var(--border)" />
            <Controls showInteractive={false} />
          </ReactFlow>
        )}
      </div>
    </div>
  );
}
