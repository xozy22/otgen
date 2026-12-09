import { useMutation, useQuery } from "@tanstack/react-query";
import { Camera, CheckCircle2, CircleAlert, Download, FileText, GitCompare, Info, Stethoscope, Trash2, XCircle } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { Badge, Button, Card, CardHeader, EmptyState, Input, PageHeader, PageLoader, Select, Table, statusTone } from "@/components/ui";
import { del, get, post, queryClient } from "@/lib/api";
import { useEvent } from "@/lib/events";
import type { CaptureT, LogEntryT } from "@/lib/types";
import { OUTCOME_LABEL, ago, bytes, fmtDate, num } from "@/lib/utils";

export function DoctorPage() {
  const { data, isLoading, refetch, isFetching } = useQuery({ queryKey: ["doctor"], queryFn: () => get<any[]>("/doctor") });
  const icon = (s: string) => s === "ok" ? <CheckCircle2 className="size-5 text-emerald-600" /> : s === "error" ? <XCircle className="size-5 text-red-600" /> : s === "warning" ? <CircleAlert className="size-5 text-amber-500" /> : <Info className="size-5 text-sky-500" />;
  return (
    <div className="p-6 max-w-4xl mx-auto">
      <PageHeader title="Doctor" description="Checks nodes, networks and the controller and tells you how to fix problems." icon={<Stethoscope className="size-5" />}
        actions={<Button onClick={() => refetch()} loading={isFetching}>Check again</Button>} />
      {isLoading ? <PageLoader /> : (
        <Card className="divide-y divide-line">
          {data?.map((c, i) => (
            <div key={i} className="flex items-start gap-3 px-5 py-3.5">
              {icon(c.status)}
              <div className="flex-1"><div className="font-medium text-sm">{c.check}</div><div className="text-sm text-muted">{c.message}</div></div>
              {c.link && <Link to={c.link}><Button size="sm" variant="outline">Open</Button></Link>}
            </div>
          ))}
        </Card>
      )}
    </div>
  );
}

export function LogsPage() {
  const [level, setLevel] = useState("");
  const [q, setQ] = useState("");
  const { data = [], isLoading } = useQuery({ queryKey: ["logs", "all", level, q], queryFn: () => get<LogEntryT[]>(`/logs?limit=500${level ? `&level=${level}` : ""}${q ? `&q=${encodeURIComponent(q)}` : ""}`) });
  const [live, setLive] = useState<LogEntryT[]>([]);
  useEvent("log", (l: LogEntryT) => { if ((!level || level.split(",").includes(l.level)) && (!q || l.message.toLowerCase().includes(q.toLowerCase()))) setLive((p) => [l, ...p].slice(0, 300)); });
  const rows = [...live, ...data.filter((d) => !live.some((l) => l.id === d.id))];
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Logs" description="Messages from nodes and runs, live." icon={<FileText className="size-5" />} />
      <div className="flex gap-2 mb-4">
        <Input placeholder="Search messages" value={q} onChange={(e) => { setQ(e.target.value); setLive([]); }} className="max-w-sm" />
        <Select className="w-48" value={level} onChange={(v) => { setLevel(v); setLive([]); }} placeholder="All levels"
          options={[{ value: "error", label: "Errors" }, { value: "warning,error", label: "Warnings and errors" }, { value: "info", label: "Info" }]} />
      </div>
      <Card>
        {isLoading ? <PageLoader /> : !rows.length ? <EmptyState title="No log messages" /> : (
          <div className="divide-y divide-line">
            {rows.map((l) => (
              <div key={`${l.id}-${l.ts}`} className="flex flex-wrap items-baseline gap-3 px-4 py-2 text-sm">
                <span className="text-xs text-muted tabular-nums w-36 shrink-0">{fmtDate(l.ts)}</span>
                <Badge tone={l.level === "error" ? "red" : l.level === "warning" ? "amber" : "neutral"}>{l.level}</Badge>
                <span className="flex-1 min-w-60">{l.message}</span>
                {l.run_id && <Link to={`/runs/${l.run_id}`} className="text-xs text-brand-700 dark:text-brand-300">run {l.run_id}</Link>}
                <span className="text-xs text-muted mono">{l.event}</span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

export function CapturesPage() {
  const { data = [], isLoading } = useQuery({ queryKey: ["captures"], queryFn: () => get<CaptureT[]>("/captures"), refetchInterval: 5000 });
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Captures" description="Packet captures of simulated devices. Start a capture from a running run." icon={<Camera className="size-5" />} />
      <Card>
        {isLoading ? <PageLoader /> : !data.length ? <EmptyState icon={<Camera className="size-5" />} title="No captures yet" description="Open a running run and click 'Capture'." /> : (
          <Table>
            <thead><tr><th>Device</th><th>Run</th><th>Status</th><th>Size</th><th>Packets</th><th>Created</th><th /></tr></thead>
            <tbody>{data.map((c) => (
              <>
                <tr key={c.id} className="cursor-pointer" onClick={() => setOpen(open === c.id ? null : c.id)}>
                  <td className="font-medium">{c.device_name || c.interface || c.node_id}</td>
                  <td>{c.run_id ? <Link to={`/runs/${c.run_id}`} onClick={(e) => e.stopPropagation()} className="text-brand-700 dark:text-brand-300">{c.run_id}</Link> : "-"}</td>
                  <td><Badge tone={statusTone(c.status)}>{c.status}</Badge> <span className="text-xs text-muted">{c.detail}</span></td>
                  <td>{bytes(c.size_bytes)}</td><td>{c.summary?.packets ?? "-"}</td><td className="text-muted">{ago(c.created_at)}</td>
                  <td className="text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    {c.status === "done" && <a href={`/api/v1/captures/${c.id}/download`}><Button size="sm"><Download className="size-3.5" />pcap</Button></a>}
                    {c.status === "done" && <Button size="sm" variant="ghost" title="Make this capture replayable"
                      onClick={async () => { try { const r = await post<any>(`/captures/${c.id}/to-library`); toast.success(`Added to the replay library (${r.conversations.length} conversations).`); } catch (e) { toast.error((e as Error).message); } }}>Add to replay library</Button>}
                    <Button size="icon" variant="ghost" onClick={async () => { await del(`/captures/${c.id}`); queryClient.invalidateQueries({ queryKey: ["captures"] }); }}><Trash2 className="size-4" /></Button>
                  </td>
                </tr>
                {open === c.id && c.summary?.protocols && (
                  <tr key={`${c.id}-d`}><td colSpan={7} className="bg-panel-2/40">
                    <div className="grid gap-4 md:grid-cols-2 p-2 text-xs">
                      <div><div className="font-medium mb-1">Protocols</div>{c.summary.protocols.map(([p, n]) => <div key={p} className="flex justify-between"><span>{p}</span><span className="tabular-nums">{n}</span></div>)}</div>
                      <div><div className="font-medium mb-1">Conversations</div>{c.summary.conversations?.map((x, i) => <div key={i} className="flex justify-between mono"><span>{x.a} &harr; {x.b} {x.protocol}</span><span>{x.packets}</span></div>)}</div>
                    </div>
                  </td></tr>
                )}
              </>
            ))}</tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}

export function ComparePage() {
  const [params] = useSearchParams();
  const a = params.get("a"), b = params.get("b");
  const { data, isLoading } = useQuery({ queryKey: ["compare", a, b], queryFn: () => get<any>(`/compare?a=${a}&b=${b}`), enabled: !!a && !!b });
  const tone: Record<string, "red" | "green" | "amber" | "neutral" | "blue"> = { regressed: "red", fixed: "green", changed: "amber", added: "blue", removed: "neutral", unchanged: "neutral" };
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Compare runs" description="What changed between two runs - e.g. before and after a firewall change." icon={<GitCompare className="size-5" />} />
      {isLoading || !data ? <PageLoader /> : (
        <Card>
          <CardHeader title={<>{data.a.name} <span className="text-muted font-normal">vs</span> {data.b.name}</>}
            description={<>{fmtDate(data.a.created_at)} vs {fmtDate(data.b.created_at)}{data.infra_changed && <Badge tone="amber" className="ml-2">Firewall configuration changed</Badge>}</>} />
          <Table>
            <thead><tr><th>Connection</th><th>Protocol</th><th>Run A</th><th>Run B</th><th>Latency A / B</th><th>Change</th></tr></thead>
            <tbody>{data.rows.map((r: any) => (
              <tr key={r.flow_id}><td className="font-medium">{r.name}</td><td>{r.protocol}</td>
                <td>{r.a ? <Badge tone={statusTone(r.a.status)}>{r.a.status} - {OUTCOME_LABEL[r.a.actual] ?? r.a.actual}</Badge> : "-"}</td>
                <td>{r.b ? <Badge tone={statusTone(r.b.status)}>{r.b.status} - {OUTCOME_LABEL[r.b.actual] ?? r.b.actual}</Badge> : "-"}</td>
                <td className="tabular-nums">{num(r.a?.latency_avg_ms, 2)} / {num(r.b?.latency_avg_ms, 2)} ms</td>
                <td><Badge tone={tone[r.change]}>{r.change}</Badge></td></tr>
            ))}</tbody>
          </Table>
        </Card>
      )}
    </div>
  );
}

export function useDeleteMutation(path: string, key: string[]) {
  return useMutation({ mutationFn: () => del(path), onSuccess: () => queryClient.invalidateQueries({ queryKey: key }) });
}
