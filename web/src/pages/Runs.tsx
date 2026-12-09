import { useQuery } from "@tanstack/react-query";
import { Activity, GitCompare } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Badge, Button, Card, EmptyState, PageHeader, PageLoader, Table } from "@/components/ui";
import { get } from "@/lib/api";
import type { Run } from "@/lib/types";
import { ago, duration, pct } from "@/lib/utils";
import { RunStatusBadge } from "./Dashboard";

export function RunsPage() {
  const navigate = useNavigate();
  const { data, isLoading } = useQuery({ queryKey: ["runs"], queryFn: () => get<Run[]>("/runs?limit=300"), refetchInterval: 10000 });
  const [pick, setPick] = useState<string[]>([]);
  if (isLoading) return <PageLoader />;
  const toggle = (id: string) => setPick((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id].slice(-2)));
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Runs" description="Every execution of a scenario with its results." icon={<Activity className="size-5" />}
        actions={<Button disabled={pick.length !== 2} onClick={() => navigate(`/compare?a=${pick[0]}&b=${pick[1]}`)}><GitCompare className="size-4" />Compare {pick.length}/2</Button>} />
      <Card>
        {!data?.length ? <EmptyState icon={<Activity className="size-5" />} title="No runs yet" description="Start a scenario to create the first run." action={<Link to="/scenarios"><Button variant="primary">Go to scenarios</Button></Link>} /> : (
          <Table>
            <thead><tr><th className="w-8" /><th>Run</th><th>Status</th><th>Verdicts</th><th>Requests</th><th>Success</th><th>Duration</th><th>Started</th></tr></thead>
            <tbody>
              {data.map((r) => {
                const c = r.verdicts?.counts ?? {};
                return (
                  <tr key={r.id} className="cursor-pointer" onClick={() => navigate(`/runs/${r.id}`)}>
                    <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={pick.includes(r.id)} onChange={() => toggle(r.id)} className="accent-brand-600" /></td>
                    <td><div className="font-medium">{r.name}</div><div className="text-xs text-muted">by {r.created_by}</div></td>
                    <td><RunStatusBadge run={r} /></td>
                    <td className="space-x-1">
                      {c.pass ? <Badge tone="green">{c.pass} pass</Badge> : null}
                      {c.fail ? <Badge tone="red">{c.fail} fail</Badge> : null}
                      {c.inconclusive ? <Badge tone="amber">{c.inconclusive} ?</Badge> : null}
                      {!c.pass && !c.fail && !c.inconclusive && <span className="text-muted">-</span>}
                    </td>
                    <td className="tabular-nums">{r.summary?.totals?.sent?.toLocaleString() ?? "-"}</td>
                    <td className="tabular-nums">{pct(r.summary?.totals?.success_rate)}</td>
                    <td>{duration(r.started_at, r.ended_at)}</td>
                    <td className="text-muted">{ago(r.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
