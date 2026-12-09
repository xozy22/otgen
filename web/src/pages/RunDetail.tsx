import { useMutation, useQuery } from "@tanstack/react-query";
import { ReactFlowProvider } from "@xyflow/react";
import { ArrowLeft, Camera, ChevronRight, Download, FileText, Play, RefreshCw, Square, Trash2 } from "lucide-react";
import { Fragment, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import { TimeChart } from "@/components/Chart";
import { Topology, type LiveFlow } from "@/components/Topology";
import {
  Badge, Button, Callout, Card, CardHeader, ConfirmDialog, Dialog, EmptyState, Field, Input, Menu, PageLoader, Select, Stat,
  Table, Tabs, statusTone,
} from "@/components/ui";
import { del, get, post, queryClient } from "@/lib/api";
import { useEvent } from "@/lib/events";
import type { CaptureT, FlowMetricsEvent, FlowVerdict, LogEntryT, Profile, ProtocolT, Run, Segment, Zone } from "@/lib/types";
import { CATEGORY_LABEL, OUTCOME_LABEL, bytes, cn, duration, fmtDate, num, pct } from "@/lib/utils";
import { RunStatusBadge } from "./Dashboard";
import { useStartRun } from "./Scenarios";

const ACTIVE = ["deploying", "running", "stopping", "evaluating"];

const EXPECT_LABEL: Record<string, string> = {
  allow: "Must be allowed", modify: "Must be allowed (NAT)", block: "Must be blocked", block_drop: "Must be blocked (drop)",
  block_reject: "Must be blocked (reject)", any: "Observe only",
};
const VERDICT_LABEL: Record<string, string> = { pass: "As intended", fail: "Deviation", inconclusive: "Not measurable", observed: "Observed" };

function ZoneDot({ zone, zones }: { zone: string; zones: Zone[] }) {
  const color = zones.find((z) => z.name === zone)?.color ?? "#94a3b8";
  return <span className="inline-flex items-center gap-1 whitespace-nowrap"><span className="size-2 rounded-full" style={{ background: color }} />{zone}</span>;
}

function VerdictRow({ f, zones }: { f: FlowVerdict; zones: Zone[] }) {
  const [open, setOpen] = useState(false);
  return (
    <Fragment>
      <tr className="cursor-pointer" onClick={() => setOpen(!open)}>
        <td><ChevronRight className={cn("size-4 text-muted transition", open && "rotate-90")} /></td>
        <td title={f.name}>
          <div className="font-medium">{f.source} <span className="text-muted">&rarr;</span> {f.target}</div>
          <div className="text-xs text-muted flex flex-wrap items-center gap-1"><ZoneDot zone={f.source_zone} zones={zones} /><span>&rarr;</span><ZoneDot zone={f.target_zone} zones={zones} /></div>
        </td>
        <td>{f.protocol_name ?? f.protocol}</td>
        <td className="whitespace-nowrap">{f.expected ? EXPECT_LABEL[f.expected] ?? f.expected : <span className="text-muted">-</span>}</td>
        <td className="max-w-md">
          <Badge tone={statusTone(f.actual)}>{OUTCOME_LABEL[f.actual] ?? f.actual}</Badge>
          {f.explanation && <div className="text-xs text-muted mt-1">{f.explanation}</div>}
          {f.firewall?.length ? (
            <div className="mt-1.5 border-l-2 border-teal-500 bg-teal-500/5 px-2 py-1 text-xs text-teal-800 dark:text-teal-300 space-y-0.5">
              {f.firewall.map((line) => <div key={line}>{line}</div>)}
            </div>
          ) : null}
        </td>
        <td className="tabular-nums whitespace-nowrap">{num(f.metrics.latency_avg_ms, 2)} ms</td>
        <td><Badge tone={statusTone(f.status)} dot>{VERDICT_LABEL[f.status] ?? f.status}</Badge></td>
      </tr>
      {open && (
        <tr><td colSpan={7} className="bg-panel-2/40">
          <div className="grid gap-4 p-2 lg:grid-cols-2">
            <div>
              <div className="text-xs mb-2"><span className="text-muted">Connection: </span>{f.name} <span className="mono text-muted">({f.source_ip} &rarr; {f.target_ip})</span>
                <span className="text-muted"> - {f.metrics.sent.toLocaleString()} requests, {pct(f.metrics.success_rate)} answered, p95 {num(f.metrics.latency_p95_ms, 2)} ms</span></div>
              {f.recommendation && <Callout tone="red" title="Recommendation">{f.recommendation}</Callout>}
              <div className="text-xs font-medium text-muted mb-1.5">Per operation type</div>
              <table className="w-full text-xs"><thead><tr className="text-muted"><th className="text-left py-1">Type</th><th className="text-left">Client ok / failed</th><th className="text-left">Seen by target</th><th className="text-left">Expected</th><th className="text-left">Actual</th></tr></thead>
                <tbody>{Object.entries(f.categories).map(([c, v]) => (
                  <tr key={c}><td className="py-1">{CATEGORY_LABEL[c] ?? c}</td><td>{v.client_ok} / {v.client_failed}</td><td>{v.server_seen}</td>
                    <td>{v.expected ? OUTCOME_LABEL[v.expected] ?? v.expected : "-"}</td><td><Badge tone={statusTone(v.status ?? v.actual)}>{OUTCOME_LABEL[v.actual] ?? v.actual}</Badge></td></tr>
                ))}</tbody></table>
              {Object.keys(f.metrics.errors).length > 0 && <div className="mt-2 text-xs"><span className="text-muted">Errors: </span>{Object.entries(f.metrics.errors).map(([k, v]) => `${k} ${v}`).join(", ")}</div>}
              {f.metrics.last_error && <div className="mt-1 text-xs mono text-red-600 break-all">{f.metrics.last_error}</div>}
            </div>
            <div className="space-y-2 text-xs">
              {f.notes.map((n, i) => <Callout key={i} tone="amber">{n}</Callout>)}
              {f.assertions.map((a, i) => (
                <div key={i} className="flex items-center gap-2"><Badge tone={a.passed ? "green" : "red"}>{a.passed ? "OK" : "FAILED"}</Badge>
                  {a.metric ? <span>{a.metric} {a.op} {a.value} (actual {a.actual ?? "-"})</span> : <span>{a.evidence?.source} {a.evidence?.field} {a.evidence?.op} {a.evidence?.value ?? ""} - {a.message}</span>}
                </div>
              ))}
              {f.evidence?.count ? (
                <div><div className="text-muted mb-1">Firewall log entries for this connection ({f.evidence.count})</div>
                  {f.evidence.top?.map(([k, n]) => <div key={k} className="mono">{n}x {k}</div>)}</div>
              ) : null}
            </div>
          </div>
        </td></tr>
      )}
    </Fragment>
  );
}

function Matrix({ run, zones }: { run: Run; zones: Zone[] }) {
  const cells = run.verdicts.matrix ?? [];
  if (!cells.length) return <EmptyState title="No matrix" description="The policy matrix appears after a run with expectations." />;
  const color = (z: string) => zones.find((x) => x.name === z)?.color ?? "#94a3b8";
  return (
    <Table>
      <thead><tr><th>Source zone</th><th>Target zone</th><th>Protocol</th><th>Operation type</th><th>Expected</th><th>Actual</th><th>Verdict</th></tr></thead>
      <tbody>{cells.map((c, i) => (
        <tr key={i}>
          <td><span className="flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: color(c.source_zone) }} />{c.source_zone}</span></td>
          <td><span className="flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: color(c.target_zone) }} />{c.target_zone}</span></td>
          <td>{c.protocol}</td><td>{CATEGORY_LABEL[c.category] ?? c.category}</td>
          <td>{c.expected.map((e) => OUTCOME_LABEL[e] ?? e).join(", ") || "-"}</td>
          <td>{c.actual.map((e) => <Badge key={e} tone={statusTone(e)} className="mr-1">{OUTCOME_LABEL[e] ?? e}</Badge>)}</td>
          <td><Badge tone={statusTone(c.status)} dot>{c.status}</Badge></td>
        </tr>
      ))}</tbody>
    </Table>
  );
}

function CaptureDialog({ run, open, onOpenChange }: { run: Run; open: boolean; onOpenChange: (o: boolean) => void }) {
  const devices = run.spec?.devices.filter((d) => !d.external) ?? [];
  const [device, setDevice] = useState("");
  const [seconds, setSeconds] = useState(30);
  const [filter, setFilter] = useState("");
  const start = useMutation({
    mutationFn: () => post("/captures", { run_id: run.id, device_id: device, duration_s: seconds, bpf_filter: filter }),
    onSuccess: () => { toast.success(`Capturing for ${seconds} s. The file appears under Captures.`); onOpenChange(false); queryClient.invalidateQueries({ queryKey: ["captures"] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Capture packets" description="Records traffic of one simulated device as a pcap file (opens in Wireshark)."
      footer={<Button variant="primary" disabled={!device} onClick={() => start.mutate()} loading={start.isPending}>Start capture</Button>}>
      <div className="space-y-4">
        <Field label="Device"><Select value={device} onChange={setDevice} placeholder="Choose a device" options={devices.map((d) => ({ value: d.id, label: d.name }))} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Duration (s)"><Input type="number" value={seconds} onChange={(e) => setSeconds(Number(e.target.value))} /></Field>
          <Field label="Filter (optional)" hint="BPF, e.g. tcp port 502"><Input className="mono" value={filter} onChange={(e) => setFilter(e.target.value)} /></Field>
        </div>
      </div>
    </Dialog>
  );
}

const REPORT_FIELDS_KEY = "otgen.report.fields";

function ReportDialog({ runId, open, onOpenChange }: { runId: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  const [fields, setFields] = useState<Record<string, string>>(() => {
    try { return JSON.parse(localStorage.getItem(REPORT_FIELDS_KEY) ?? "{}"); } catch { return {}; }
  });
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => setFields((f) => ({ ...f, [k]: e.target.value }));
  const openReport = () => {
    localStorage.setItem(REPORT_FIELDS_KEY, JSON.stringify(fields));
    const q = new URLSearchParams(Object.entries(fields).filter(([, v]) => v.trim()));
    window.open(`/api/v1/runs/${runId}/report.html${q.size ? `?${q}` : ""}`, "_blank");
    onOpenChange(false);
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Customer report"
      description="A readable report with device names, zones and plain-language results. Print it to PDF from the browser. All fields are optional."
      footer={<Button variant="primary" onClick={openReport}><FileText className="size-4" />Open report</Button>}>
      <div className="space-y-4">
        <Field label="Title" hint="Default: Firewall segmentation test"><Input value={fields.title ?? ""} onChange={set("title")} placeholder="Firewall segmentation test" /></Field>
        <Field label="Customer"><Input value={fields.customer ?? ""} onChange={set("customer")} placeholder="e.g. Example Manufacturing GmbH" /></Field>
        <Field label="Firewall under test"><Input value={fields.firewall ?? ""} onChange={set("firewall")} placeholder="e.g. FortiGate 100F, FortiOS 8.0.2" /></Field>
        <Field label="Prepared by" hint="Default: the user who started the run"><Input value={fields.prepared_by ?? ""} onChange={set("prepared_by")} /></Field>
      </div>
    </Dialog>
  );
}

export function RunDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState("live");
  const [capture, setCapture] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [confirmStop, setConfirmStop] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const { data: run, isLoading } = useQuery({ queryKey: ["run", id], queryFn: () => get<Run>(`/runs/${id}`), refetchInterval: (q) => (q.state.data && ACTIVE.includes(q.state.data.status) ? 5000 : false) });
  const { data: profiles = [] } = useQuery({ queryKey: ["profiles"], queryFn: () => get<Profile[]>("/profiles") });
  const { data: protocols = [] } = useQuery({ queryKey: ["protocols"], queryFn: () => get<ProtocolT[]>("/protocols"), staleTime: Infinity });
  const { data: segments = [] } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments") });
  const { data: zones = [] } = useQuery({ queryKey: ["zones"], queryFn: () => get<Zone[]>("/zones") });
  const { data: liveInit } = useQuery({ queryKey: ["live", id], queryFn: () => get<{ flows: Record<string, LiveFlow>; servers: Record<string, { requests: number }> }>(`/runs/${id}/live`) });
  const { data: tsInit } = useQuery({ queryKey: ["ts", id], queryFn: () => get<any[]>(`/runs/${id}/timeseries`) });
  const { data: logs = [] } = useQuery({ queryKey: ["logs", id], queryFn: () => get<LogEntryT[]>(`/logs?run_id=${id}&limit=300`) });
  const { data: captures = [] } = useQuery({ queryKey: ["captures", id], queryFn: () => get<CaptureT[]>(`/captures?run_id=${id}`) });
  const [live, setLive] = useState<Record<string, LiveFlow>>({});
  const [servers, setServers] = useState<Record<string, { requests: number }>>({});
  const [ts, setTs] = useState<Map<number, { sent: number; ok: number; failed: number; lat: number[] }>>(new Map());
  const [liveLogs, setLiveLogs] = useState<LogEntryT[]>([]);
  const startAgain = useStartRun();

  useEffect(() => { if (liveInit) { setLive(liveInit.flows); setServers(liveInit.servers); } }, [liveInit]);
  useEffect(() => {
    if (!tsInit) return;
    setTs(new Map(tsInit.map((r) => [r.ts, { sent: r.sent, ok: r.ok, failed: r.failed, lat: r.lat_avg != null ? [r.lat_avg] : [] }])));
  }, [tsInit]);
  useEvent("metrics", (d: { run_id: string; flows: FlowMetricsEvent[]; servers: { device_id: string; requests: number }[] }) => {
    if (d.run_id !== id) return;
    setLive((prev) => {
      const next = { ...prev };
      for (const f of d.flows) {
        const cur = next[f.flow_id] ?? { sent: 0, ok: 0, failed: 0 };
        next[f.flow_id] = { sent: cur.sent + f.sent, ok: cur.ok + f.ok, failed: cur.failed + f.failed, last_lat_ms: f.lat_avg_ms ?? cur.last_lat_ms,
          last_error: f.failed ? (f.last_error ?? Object.keys(f.errors ?? {}).join(", ")) : cur.last_error };
      }
      return next;
    });
    setServers((prev) => {
      const next = { ...prev };
      for (const s of d.servers) next[s.device_id] = { requests: (next[s.device_id]?.requests ?? 0) + s.requests };
      return next;
    });
    setTs((prev) => {
      const next = new Map(prev);
      for (const f of d.flows) {
        const cur = next.get(f.ts) ?? { sent: 0, ok: 0, failed: 0, lat: [] };
        next.set(f.ts, { sent: cur.sent + f.sent, ok: cur.ok + f.ok, failed: cur.failed + f.failed, lat: f.lat_avg_ms != null ? [...cur.lat, f.lat_avg_ms] : cur.lat });
      }
      return next;
    });
  });
  useEvent("log", (l: LogEntryT) => { if (l.run_id === id) setLiveLogs((p) => [l, ...p].slice(0, 500)); });

  const stop = useMutation({ mutationFn: () => post(`/runs/${id}/stop`), onSuccess: () => { toast.success("Stopping..."); setConfirmStop(false); } });
  const reeval = useMutation({ mutationFn: () => post<Run>(`/runs/${id}/reevaluate`), onSuccess: (r) => { queryClient.setQueryData(["run", id], (o: Run) => ({ ...o, ...r })); toast.success("Re-evaluated."); } });

  const series = useMemo(() => {
    const rows = [...ts.entries()].sort((a, b) => a[0] - b[0]);
    return [
      { name: "Requests/s", color: "#14b8a6", area: true, data: rows.map(([t, v]) => [t * 1000, v.sent] as [number, number]) },
      { name: "Errors/s", color: "#ef4444", type: "bar" as const, data: rows.map(([t, v]) => [t * 1000, v.failed] as [number, number]) },
      { name: "Latency ms", color: "#6366f1", yAxis: 1, data: rows.map(([t, v]) => [t * 1000, v.lat.length ? v.lat.reduce((a, b) => a + b, 0) / v.lat.length : null] as [number, number | null]) },
    ];
  }, [ts]);

  if (isLoading || !run) return <PageLoader />;
  const active = ACTIVE.includes(run.status);
  const totals = Object.values(live).reduce((a, f) => ({ sent: a.sent + f.sent, ok: a.ok + f.ok, failed: a.failed + f.failed }), { sent: 0, ok: 0, failed: 0 });
  const recentLat = [...ts.values()].slice(-10).flatMap((v) => v.lat);
  const avgLat = recentLat.length ? recentLat.reduce((a, b) => a + b, 0) / recentLat.length : null;
  const allLogs = [...liveLogs, ...logs.filter((l) => !liveLogs.some((x) => x.id === l.id))];
  const counts = run.verdicts?.counts ?? {};
  const issues = run.summary?.issues ?? [];

  return (
    <div className="p-6 max-w-[1500px] mx-auto space-y-5">
      <Link to="/runs" className="inline-flex items-center gap-1 text-sm text-muted hover:text-[var(--text)]"><ArrowLeft className="size-4" />Runs</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3"><h1 className="text-xl font-semibold">{run.name}</h1><RunStatusBadge run={run} /></div>
          <div className="text-sm text-muted mt-1">
            {run.started_at ? <>Started {fmtDate(run.started_at)} - {duration(run.started_at, run.ended_at)}</> : "Deploying..."}
            {run.summary?.duration_s && active ? ` of ${duration(new Date(0).toISOString(), new Date(run.summary.duration_s * 1000).toISOString())}` : ""}
            {" - "}by {run.created_by} - seed <span className="mono">{run.seed}</span>
            {run.summary?.stop_reason && <> - {run.summary.stop_reason}</>}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {active && <Button variant="danger" onClick={() => setConfirmStop(true)} disabled={run.status === "stopping"}><Square className="size-4" />Stop</Button>}
          <Button onClick={() => setCapture(true)} disabled={!active}><Camera className="size-4" />Capture</Button>
          {!active && run.scenario_id && <Button onClick={() => startAgain.mutate({ scenario_id: run.scenario_id! })} loading={startAgain.isPending}><Play className="size-4" />Run again</Button>}
          {!active && (
            <Menu trigger={<Button variant="primary"><FileText className="size-4" />Report</Button>} items={[
              { label: "Customer report (print to PDF)...", icon: <FileText className="size-4" />, onSelect: () => setReportOpen(true) },
              { label: "Download JSON", icon: <Download className="size-4" />, onSelect: () => (location.href = `/api/v1/runs/${id}/report.json`) },
              { label: "Download JUnit XML (CI)", icon: <Download className="size-4" />, onSelect: () => (location.href = `/api/v1/runs/${id}/report.xml`) },
              { label: "Download CSV", icon: <Download className="size-4" />, onSelect: () => (location.href = `/api/v1/runs/${id}/report.csv`) },
              "sep",
              { label: "Re-evaluate results", icon: <RefreshCw className="size-4" />, onSelect: () => reeval.mutate() },
              { label: "Delete run", icon: <Trash2 className="size-4" />, danger: true, onSelect: () => setConfirmDelete(true) },
            ]} />
          )}
        </div>
      </div>

      {run.error && <Callout tone="red" title="The run failed">{run.error}</Callout>}
      {run.summary?.deploy_warnings && <Callout tone="amber" title="Some devices could not start">{Object.values(run.summary.deploy_warnings).join("; ")}</Callout>}
      {issues.filter((i) => i.level === "warning").length > 0 && <Callout tone="amber" title="Warnings">{issues.filter((i) => i.level === "warning").map((i) => i.message).join(" ")}</Callout>}

      <div className="grid gap-4 grid-cols-2 lg:grid-cols-4">
        <Stat label="Requests" value={(active ? totals.sent : run.summary?.totals?.sent ?? totals.sent).toLocaleString()} sub={`${Object.keys(live).length} active connections`} />
        <Stat label="Success rate" value={pct(active ? (totals.sent ? totals.ok / totals.sent : null) : run.summary?.totals?.success_rate)}
          tone={totals.failed > totals.ok ? "red" : undefined} sub={`${(active ? totals.failed : run.summary?.totals?.failed ?? 0).toLocaleString()} failed`} />
        <Stat label="Latency (recent avg)" value={avgLat != null ? `${avgLat.toFixed(2)} ms` : "-"} sub="round trip, all connections" />
        {active ? <Stat label="Target requests seen" value={Object.values(servers).reduce((a, s) => a + s.requests, 0).toLocaleString()} sub="observed by simulated servers" /> : (
          <Stat label="Verdicts" value={<span className="flex gap-2 text-lg">{counts.pass ? <Badge tone="green">{counts.pass} pass</Badge> : null}{counts.fail ? <Badge tone="red">{counts.fail} fail</Badge> : null}{counts.inconclusive ? <Badge tone="amber">{counts.inconclusive} ?</Badge> : null}{!counts.pass && !counts.fail && !counts.inconclusive ? "-" : null}</span>}
            sub={run.summary?.result ? `Overall: ${run.summary.result}` : "No expectations defined"} />
        )}
      </div>

      <Tabs value={tab} onValueChange={setTab} tabs={[
        { value: "live", label: active ? "Live view" : "Topology" },
        { value: "results", label: "Connections", count: run.spec?.connections.length },
        { value: "matrix", label: "Policy matrix" },
        { value: "chart", label: "Charts" },
        { value: "logs", label: "Logs", count: allLogs.length },
        { value: "captures", label: "Captures", count: captures.length },
      ]} />

      {tab === "live" && run.spec && (
        <Card className="h-[560px] overflow-hidden">
          <ReactFlowProvider>
            <Topology devices={run.spec.devices} connections={run.spec.connections} profiles={profiles} segments={segments} zones={zones}
              protocols={protocols} placement={run.placement} live={live} liveServers={servers} />
          </ReactFlowProvider>
        </Card>
      )}

      {tab === "results" && (
        <Card>
          {run.verdicts?.flows?.length ? (
            <Table>
              <thead><tr><th className="w-6" /><th>Communication path</th><th>Protocol</th><th>Intended</th><th>What happened</th><th>Latency</th><th>Assessment</th></tr></thead>
              <tbody>{run.verdicts.flows.map((f) => <VerdictRow key={f.flow_id} f={f} zones={zones} />)}</tbody>
            </Table>
          ) : (
            <Table>
              <thead><tr><th>Connection</th><th>Protocol</th><th>Requests</th><th>OK</th><th>Failed</th><th>Latency</th><th>Last error</th></tr></thead>
              <tbody>{run.spec?.connections.map((c) => {
                const l = live[c.id];
                const s = run.spec!.devices.find((d) => d.id === c.source)?.name;
                const t = run.spec!.devices.find((d) => d.id === c.target)?.name;
                return (
                  <tr key={c.id}><td className="font-medium">{c.name || `${s} -> ${t}`}</td><td>{c.protocol}</td>
                    <td className="tabular-nums">{l?.sent?.toLocaleString() ?? 0}</td><td className="tabular-nums text-emerald-600">{l?.ok?.toLocaleString() ?? 0}</td>
                    <td className="tabular-nums text-red-600">{l?.failed?.toLocaleString() ?? 0}</td><td className="tabular-nums">{l?.last_lat_ms != null ? `${l.last_lat_ms.toFixed(2)} ms` : "-"}</td>
                    <td className="text-xs text-red-600 max-w-xs truncate">{l?.last_error ?? ""}</td></tr>
                );
              })}</tbody>
            </Table>
          )}
          {active && <div className="px-5 py-3 text-xs text-muted border-t border-line">Verdicts (pass/fail) are calculated when the run ends.</div>}
        </Card>
      )}

      {tab === "matrix" && <Card>{active ? <EmptyState title="Available after the run" description="The zone-to-zone policy matrix is calculated when the run ends." /> : <Matrix run={run} zones={zones} />}</Card>}

      {tab === "chart" && (
        <Card><CardHeader title="Traffic over time" description="Requests, errors and latency per second (all connections)" />
          <div className="px-3 pb-3"><TimeChart series={series} height={320} yNames={["req/s", "ms"]} /></div></Card>
      )}

      {tab === "logs" && (
        <Card>
          {!allLogs.length ? <EmptyState title="No log messages" description="Warnings and errors from the nodes appear here live." /> : (
            <div className="divide-y divide-line max-h-[560px] overflow-y-auto">
              {allLogs.map((l) => (
                <div key={l.id ?? `${l.ts}-${l.message}`} className="flex gap-3 px-4 py-2 text-sm">
                  <span className="text-xs text-muted tabular-nums whitespace-nowrap">{new Date(l.ts).toLocaleTimeString()}</span>
                  <Badge tone={l.level === "error" ? "red" : l.level === "warning" ? "amber" : "neutral"}>{l.level}</Badge>
                  <span className="flex-1">{l.message}</span><span className="text-xs text-muted mono">{l.event}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "captures" && (
        <Card>
          <CardHeader title="Packet captures" actions={<Button size="sm" onClick={() => setCapture(true)} disabled={!active}><Camera className="size-4" />New capture</Button>} />
          {!captures.length ? <EmptyState title="No captures" description="Capture packets of a simulated device while the run is active." className="py-8" /> : (
            <Table><thead><tr><th>Device</th><th>Status</th><th>Size</th><th>Packets</th><th /></tr></thead>
              <tbody>{captures.map((c) => (
                <tr key={c.id}><td>{c.device_name}</td><td><Badge tone={statusTone(c.status)}>{c.status}</Badge> <span className="text-xs text-muted">{c.detail}</span></td>
                  <td>{bytes(c.size_bytes)}</td><td>{c.summary?.packets ?? "-"}</td>
                  <td className="text-right">{c.status === "done" && <a href={`/api/v1/captures/${c.id}/download`}><Button size="sm"><Download className="size-3.5" />pcap</Button></a>}</td></tr>
              ))}</tbody></Table>
          )}
        </Card>
      )}

      <CaptureDialog run={run} open={capture} onOpenChange={setCapture} />
      <ReportDialog runId={run.id} open={reportOpen} onOpenChange={setReportOpen} />
      <ConfirmDialog open={confirmStop} onOpenChange={setConfirmStop} title="Stop run" confirmLabel="Stop" danger onConfirm={() => stop.mutate()} loading={stop.isPending}
        message="Traffic stops, simulated devices are removed and the results are evaluated." />
      <ConfirmDialog open={confirmDelete} onOpenChange={setConfirmDelete} title="Delete run" confirmLabel="Delete" danger
        onConfirm={async () => { await del(`/runs/${id}`); navigate("/runs"); }} message="Results, metrics and logs of this run are deleted permanently." />
    </div>
  );
}
