import {
  Background, BaseEdge, Controls, EdgeLabelRenderer, Handle, MiniMap, Position, ReactFlow, getBezierPath,
  useNodesState, type Connection, type Edge, type EdgeProps, type Node, type NodeProps,
} from "@xyflow/react";
import {
  Box, Boxes, Building, Cpu, Database, Globe, Laptop, Monitor, Network, RadioTower, Router, Server, Target, Zap,
} from "lucide-react";
import { useEffect, useMemo } from "react";
import type { ConnectionSpec, DeviceSpec, Issue, Profile, ProtocolT, Segment, Zone } from "@/lib/types";
import { cn } from "@/lib/utils";

export const ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  cpu: Cpu, boxes: Boxes, box: Box, "radio-tower": RadioTower, zap: Zap, building: Building, router: Router,
  monitor: Monitor, server: Server, laptop: Laptop, database: Database, network: Network, target: Target, globe: Globe,
};

export interface LiveFlow { sent: number; ok: number; failed: number; last_lat_ms?: number | null; last_error?: string | null; rate?: number }

interface DeviceData extends Record<string, unknown> {
  device: DeviceSpec; profile?: Profile; segment?: Segment; zone?: Zone; ip?: string; nodeName?: string;
  issues: Issue[]; live?: { requests: number } | null; selected: boolean;
}

function DeviceNode({ data }: NodeProps<Node<DeviceData>>) {
  const d = data.device;
  const Icon = ICONS[data.profile?.icon ?? (d.external ? "globe" : "box")] ?? Box;
  const errors = data.issues.filter((i) => i.level === "error");
  const warnings = data.issues.filter((i) => i.level === "warning");
  return (
    <div className={cn("w-[190px] rounded-xl border bg-panel shadow-sm transition", data.selected ? "border-brand-500 ring-3 ring-brand-500/20" : "border-line",
      errors.length && "border-red-500/60")}>
      <Handle type="target" position={Position.Left} />
      <div className="h-1 rounded-t-xl" style={{ background: data.zone?.color ?? (d.external ? "#94a3b8" : "#cbd5e1") }} />
      <div className="flex items-start gap-2.5 p-2.5">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-panel-2"><Icon className="size-[18px] text-muted" /></div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13px] font-semibold leading-tight">{d.name}</div>
          <div className="truncate text-[11px] text-muted">{data.profile?.name ?? (d.external ? "External device" : "Custom device")}</div>
          <div className="mt-1 truncate text-[11px] mono">{data.ip ?? d.ip ?? <span className="text-muted">auto IP</span>}</div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1 border-t border-line px-2.5 py-1.5 text-[10px]">
        <span className="rounded bg-panel-2 px-1.5 py-0.5 text-muted truncate max-w-[110px]">{data.segment?.name ?? (d.external ? "external" : "no segment")}</span>
        {d.roles.filter((r) => r.role === "server").map((r) => <span key={r.protocol} className="rounded bg-brand-500/10 px-1.5 py-0.5 text-brand-700 dark:text-brand-300">{r.protocol}</span>)}
        {data.live && <span className="ml-auto rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300 tabular-nums">{data.live.requests.toLocaleString()} req</span>}
        {!data.live && (errors.length > 0 || warnings.length > 0) && (
          <span className={cn("ml-auto rounded px-1.5 py-0.5 font-medium", errors.length ? "bg-red-500/12 text-red-600" : "bg-amber-500/15 text-amber-700")}>
            {errors.length || warnings.length} {errors.length ? "error" : "warning"}
          </span>
        )}
      </div>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

interface FlowEdgeData extends Record<string, unknown> {
  conn: ConnectionSpec; label: string; live?: LiveFlow | null; issue?: boolean; selected: boolean;
}

function FlowEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data }: EdgeProps<Edge<FlowEdgeData>>) {
  const [path, lx, ly] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  const c = data!.conn;
  const live = data!.live;
  let color = "#94a3b8";
  if (live && live.sent > 0) {
    const ratio = live.ok / Math.max(1, live.ok + live.failed);
    color = ratio > 0.95 ? "#10b981" : ratio > 0.2 ? "#f59e0b" : "#ef4444";
  } else if (c.expect) {
    color = c.expect.outcome === "allow" ? "#10b981" : c.expect.outcome === "any" ? "#94a3b8" : "#ef4444";
  }
  if (!c.enabled) color = "#cbd5e1";
  return (
    <>
      <BaseEdge id={id} path={path} style={{ stroke: color, strokeWidth: data!.selected ? 3 : 2, strokeDasharray: c.enabled ? (c.expect && !live && c.expect.outcome !== "allow" ? "6 4" : undefined) : "2 4" }} />
      <EdgeLabelRenderer>
        <div style={{ transform: `translate(-50%, -50%) translate(${lx}px,${ly}px)`, pointerEvents: "all" }}
          className={cn("nodrag nopan absolute rounded-md border bg-panel px-1.5 py-0.5 text-[10px] font-medium shadow-sm cursor-pointer", data!.selected ? "border-brand-500" : "border-line", data!.issue && "border-red-500 text-red-600")}>
          {data!.label}
          {live && live.sent > 0 && <span className="ml-1 tabular-nums text-muted">{live.last_lat_ms != null ? `${live.last_lat_ms.toFixed(1)} ms` : ""} {live.failed ? `- ${live.failed} err` : ""}</span>}
          {!live && c.expect && <span className={cn("ml-1", c.expect.outcome === "allow" ? "text-emerald-600" : "text-red-600")}>{c.expect.outcome === "allow" ? "expect allow" : c.expect.outcome === "any" ? "" : "expect block"}</span>}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const nodeTypes = { device: DeviceNode };
const edgeTypes = { flow: FlowEdge };

export function Topology({
  devices, connections, profiles, segments, zones, protocols, placement, issues, live, liveServers, selected, editable,
  onSelect, onMove, onConnect, onDropProfile,
}: {
  devices: DeviceSpec[]; connections: ConnectionSpec[]; profiles: Profile[]; segments: Segment[]; zones: Zone[];
  protocols: ProtocolT[]; placement?: Record<string, { ip?: string; node_name?: string }>; issues?: Issue[];
  live?: Record<string, LiveFlow>; liveServers?: Record<string, { requests: number }>;
  selected?: { kind: "device" | "connection"; id: string } | null; editable?: boolean;
  onSelect?: (s: { kind: "device" | "connection"; id: string } | null) => void;
  onMove?: (id: string, x: number, y: number) => void; onConnect?: (source: string, target: string) => void;
  onDropProfile?: (profileId: string, x: number, y: number) => void;
}) {
  const built = useMemo<Node<DeviceData>[]>(() => devices.map((d) => {
    const segment = segments.find((s) => s.id === d.segment_id);
    return {
      id: d.id, type: "device", position: d.position,
      data: {
        device: d, profile: profiles.find((p) => p.id === d.profile), segment, zone: zones.find((z) => z.id === segment?.zone_id),
        ip: placement?.[d.id]?.ip, nodeName: placement?.[d.id]?.node_name, issues: (issues ?? []).filter((i) => i.device_id === d.id),
        live: liveServers ? (liveServers[d.id] ?? { requests: 0 }) : null, selected: selected?.kind === "device" && selected.id === d.id,
      },
    };
  }), [devices, segments, profiles, zones, placement, issues, liveServers, selected]);
  const [nodes, setNodes, onNodesChange] = useNodesState<Node<DeviceData>>(built);
  useEffect(() => setNodes(built), [built, setNodes]);

  const edges = useMemo<Edge<FlowEdgeData>[]>(() => connections.map((c) => {
    const proto = protocols.find((p) => p.name === c.protocol);
    const preset = proto?.presets.find((p) => p.key === c.preset);
    return {
      id: c.id, source: c.source, target: c.target, type: "flow",
      className: live && c.enabled ? "edge-live" : undefined,
      data: { conn: c, label: `${proto?.display_name ?? c.protocol}${preset ? ` - ${preset.name.split(" (")[0]}` : ""}`,
        live: live ? live[c.id] ?? null : null, issue: (issues ?? []).some((i) => i.connection_id === c.id && i.level === "error"),
        selected: selected?.kind === "connection" && selected.id === c.id },
    };
  }), [connections, protocols, live, issues, selected]);

  return (
    <div className="h-full w-full" onDragOver={(e) => { if (editable) { e.preventDefault(); e.dataTransfer.dropEffect = "copy"; } }}>
      <ReactFlow
        nodes={nodes} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes}
        onNodesChange={onNodesChange}
        nodesDraggable={!!editable} nodesConnectable={!!editable} elementsSelectable
        onNodeDragStop={(_, n) => onMove?.(n.id, Math.round(n.position.x), Math.round(n.position.y))}
        onConnect={(c: Connection) => c.source && c.target && c.source !== c.target && onConnect?.(c.source, c.target)}
        onNodeClick={(_, n) => onSelect?.({ kind: "device", id: n.id })}
        onEdgeClick={(_, e) => onSelect?.({ kind: "connection", id: e.id })}
        onPaneClick={() => onSelect?.(null)}
        onInit={(inst) => { (window as any).__otgenFlow = inst; }}
        fitView
        fitViewOptions={{ padding: 0.2, maxZoom: 1.1 }}
        onDrop={(e) => {
          const profileId = e.dataTransfer.getData("application/otgen-profile");
          if (!profileId || !onDropProfile) return;
          e.preventDefault();
          const inst = (window as any).__otgenFlow;
          const pos = inst?.screenToFlowPosition({ x: e.clientX, y: e.clientY }) ?? { x: 100, y: 100 };
          onDropProfile(profileId, Math.round(pos.x - 95), Math.round(pos.y - 40));
        }}
        deleteKeyCode={null}
        proOptions={{ hideAttribution: true }}
        minZoom={0.2}
      >
        <Background gap={20} size={1.2} color="var(--border)" />
        <Controls showInteractive={false} />
        <MiniMap pannable zoomable className="!bg-panel max-md:!hidden" nodeColor={() => "#14b8a6"} />
      </ReactFlow>
    </div>
  );
}
