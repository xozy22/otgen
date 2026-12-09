import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowRight, Check, CircleDot, Network, Play, Server, Workflow } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { Badge, Button, Card, CardHeader, EmptyState, PageLoader, Stat, statusTone } from "@/components/ui";
import { get } from "@/lib/api";
import type { Run } from "@/lib/types";
import { ago, cn, duration, pct } from "@/lib/utils";

const CHECKLIST = [
  { key: "adopt_node", title: "Adopt a node", text: "Start a node appliance in Proxmox. It shows up on the Nodes page - click Adopt.", to: "/nodes" },
  { key: "networks", title: "Confirm your networks", text: "Accept the detected VLANs and subnets or add a segment by hand.", to: "/networks" },
  { key: "devices", title: "Place devices", text: "Create a scenario (a template is the fastest start) and drop devices into segments.", to: "/scenarios" },
  { key: "connections", title: "Connect them", text: "Draw a line from an HMI to a PLC and pick a communication preset.", to: "/scenarios" },
  { key: "run", title: "Start traffic", text: "Press Start and watch the live view. Results appear automatically.", to: "/scenarios" },
];

export function RunStatusBadge({ run }: { run: Run }) {
  const result = run.summary?.result;
  if (run.status === "completed" && result) return <Badge tone={statusTone(result)} dot>{result === "observed" ? "completed" : result}</Badge>;
  return <Badge tone={statusTone(run.status)} dot>{run.status}</Badge>;
}

export function Dashboard() {
  const navigate = useNavigate();
  const { data, isLoading } = useQuery({ queryKey: ["overview"], queryFn: () => get<any>("/overview"), refetchInterval: 10000 });
  if (isLoading || !data) return <PageLoader />;
  const checklist = data.checklist as Record<string, boolean>;
  const done = Object.values(checklist).filter(Boolean).length;
  const nextStep = CHECKLIST.find((c) => !checklist[c.key]);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Dashboard</h1>
          <p className="text-sm text-muted">Overview of nodes, networks and traffic.</p>
        </div>
        <Button variant="primary" onClick={() => navigate("/scenarios")}><Play className="size-4" />Start traffic</Button>
      </div>

      {done < CHECKLIST.length && (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 pt-4">
            <div>
              <h3 className="font-semibold">Getting started</h3>
              <p className="text-sm text-muted">{done} of {CHECKLIST.length} done - about 10 minutes to your first test.</p>
            </div>
            <div className="h-2 w-48 rounded-full bg-panel-2 overflow-hidden">
              <div className="h-full bg-brand-500 transition-all" style={{ width: `${(done / CHECKLIST.length) * 100}%` }} />
            </div>
          </div>
          <div className="grid gap-px bg-[var(--border)] mt-4 sm:grid-cols-5 border-t border-line">
            {CHECKLIST.map((c, i) => {
              const isDone = checklist[c.key];
              const isNext = nextStep?.key === c.key;
              return (
                <Link key={c.key} to={c.to} className={cn("bg-panel p-4 hover:bg-panel-2 transition group", isNext && "bg-brand-500/[0.06]")}>
                  <div className="flex items-center gap-2">
                    <span className={cn("flex size-6 items-center justify-center rounded-full text-xs font-semibold",
                      isDone ? "bg-brand-600 text-white" : isNext ? "bg-brand-500/15 text-brand-700 dark:text-brand-300 ring-2 ring-brand-500/30" : "bg-panel-2 text-muted")}>
                      {isDone ? <Check className="size-3.5" /> : i + 1}
                    </span>
                    <span className={cn("text-sm font-medium", isDone && "text-muted line-through")}>{c.title}</span>
                  </div>
                  <p className="text-xs text-muted mt-2 leading-relaxed">{c.text}</p>
                  {isNext && <span className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-brand-700 dark:text-brand-300">Do this next <ArrowRight className="size-3 group-hover:translate-x-0.5 transition" /></span>}
                </Link>
              );
            })}
          </div>
        </Card>
      )}

      <div className="grid gap-4 grid-cols-2 lg:grid-cols-4">
        <Stat label="Nodes online" value={`${data.nodes.online} / ${data.nodes.total}`} icon={<Server className="size-4" />}
          sub={data.nodes.pending ? <Link to="/nodes" className="text-amber-600 font-medium">{data.nodes.pending} waiting for adoption</Link> : "All nodes adopted"} />
        <Stat label="Network segments" value={data.segments} icon={<Network className="size-4" />} sub={`${data.segments_attached} connected to nodes`} />
        <Stat label="Scenarios" value={data.scenarios} icon={<Workflow className="size-4" />} sub={`${data.runs_total} runs so far`} />
        <Stat label="Active runs" value={data.active_runs.length} icon={<Activity className="size-4" />} tone={data.active_runs.length ? "green" : undefined}
          sub={data.active_runs.length ? "Traffic is flowing" : "Idle"} />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Active runs" description="Live traffic right now" />
          {data.active_runs.length === 0 ? (
            <EmptyState icon={<CircleDot className="size-5" />} title="No traffic running" description="Start a scenario to generate traffic." className="py-8" />
          ) : (
            <div className="divide-y divide-line border-t border-line">
              {data.active_runs.map((r: Run) => (
                <Link key={r.id} to={`/runs/${r.id}`} className="flex items-center justify-between px-5 py-3 hover:bg-panel-2">
                  <div>
                    <div className="font-medium text-sm">{r.name}</div>
                    <div className="text-xs text-muted">running for {duration(r.started_at)} - by {r.created_by}</div>
                  </div>
                  <RunStatusBadge run={r} />
                </Link>
              ))}
            </div>
          )}
        </Card>
        <Card>
          <CardHeader title="Recent runs" actions={<Link to="/runs" className="text-sm text-brand-700 dark:text-brand-300">View all</Link>} />
          {data.recent_runs.length === 0 ? (
            <EmptyState title="No runs yet" description="Results of your test runs appear here." className="py-8" />
          ) : (
            <div className="divide-y divide-line border-t border-line">
              {data.recent_runs.map((r: Run) => (
                <Link key={r.id} to={`/runs/${r.id}`} className="flex items-center justify-between gap-3 px-5 py-3 hover:bg-panel-2">
                  <div className="min-w-0">
                    <div className="font-medium text-sm truncate">{r.name}</div>
                    <div className="text-xs text-muted">{ago(r.created_at)}
                      {r.summary?.totals?.success_rate !== undefined && r.summary?.totals?.success_rate !== null && <> - success {pct(r.summary.totals.success_rate)}</>}
                    </div>
                  </div>
                  <RunStatusBadge run={r} />
                </Link>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
