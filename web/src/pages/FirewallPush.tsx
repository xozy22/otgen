import { useMutation, useQuery } from "@tanstack/react-query";
import { AlertTriangle, Check, Download, Eye, ShieldCheck, X } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Badge, Button, Callout, ConfirmDialog, Dialog, Field, Select, Spinner, Switch } from "@/components/ui";
import { can, useMe } from "@/components/Layout";
import { ApiError, get, post } from "@/lib/api";
import { fmtDate } from "@/lib/utils";

type Options = { trunk_interface: string; send_logs: boolean; ips: boolean; ips_anomalies: boolean; strict_apps: boolean };
type Port = { name: string; type: string; alias: string; vlans: number };
type Action = { kind: string; op: "create" | "update" | "delete" | "keep" | "adopt"; name: string; label: string; changes: string[] };
type PlanT = {
  groups: { kind: string; label: string; actions: Action[] }[];
  warnings: string[]; summary: Record<string, number>; digest: string; changes: number;
};
type StepT = { kind: string; op: string; name: string; ok: boolean; error?: string };
type Backup = { name: string; size: number; created_at: string; password: string | null };

const OP: Record<string, { label: string; tone: "green" | "blue" | "red" | "neutral" }> = {
  create: { label: "create", tone: "green" }, update: { label: "change", tone: "blue" }, adopt: { label: "take over", tone: "blue" },
  delete: { label: "delete", tone: "red" }, keep: { label: "unchanged", tone: "neutral" },
};

function BackupPassword({ value }: { value: string }) {
  const [shown, setShown] = useState(false);
  return (
    <span className="inline-flex items-center gap-1 text-muted" title="The firewall encrypts the passwords in the backup with it. You need it to restore the backup.">
      - restore password:
      <span className="mono">{shown ? value : "••••••••"}</span>
      <button className="underline cursor-pointer" onClick={() => setShown(!shown)}>{shown ? "hide" : "show"}</button>
      <button className="underline cursor-pointer" onClick={() => { navigator.clipboard.writeText(value); toast.success("Password copied."); }}>copy</button>
    </span>
  );
}

export function FirewallPushDialog({ integration, open, onOpenChange }: { integration: { id: string; name: string } | null; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { data: me } = useMe();
  const id = integration?.id;
  const { data: setup, isLoading, error } = useQuery({
    queryKey: ["fgt-push", id], queryFn: () => get<{ options: Options; ports: Port[] }>(`/integrations/${id}/fortigate/push`), enabled: open && !!id, retry: false,
  });
  const backups = useQuery({ queryKey: ["fgt-backups", id], queryFn: () => get<Backup[]>(`/integrations/${id}/fortigate/backups`), enabled: open && !!id && can(me, "admin") });
  const [opts, setOpts] = useState<Options | null>(null);
  const [plan, setPlan] = useState<PlanT | null>(null);
  const [result, setResult] = useState<{ ok: boolean; log: StepT[]; backup: string } | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [showKeep, setShowKeep] = useState(false);

  useEffect(() => { if (setup) setOpts(setup.options); }, [setup]);
  useEffect(() => { if (!open) { setPlan(null); setResult(null); setOpts(null); } }, [open]);

  const preview = useMutation({
    mutationFn: () => post<PlanT>(`/integrations/${id}/fortigate/plan`, opts),
    onSuccess: (p) => { setPlan(p); setResult(null); },
    onError: (e: ApiError) => toast.error(e.message),
  });
  const applyIt = useMutation({
    mutationFn: () => post<{ ok: boolean; log: StepT[]; backup: string }>(`/integrations/${id}/fortigate/apply`, { digest: plan!.digest }),
    onSuccess: (r) => {
      setResult(r); setConfirm(false); backups.refetch();
      r.ok ? toast.success("The firewall configuration was applied.") : toast.error("Applying stopped at an error - see the log.");
    },
    onError: (e: ApiError) => { setConfirm(false); toast.error(e.message); if (e.status === 409) setPlan(null); },
  });

  const s = plan?.summary;
  return (
    <Dialog open={open} onOpenChange={onOpenChange} wide="xl" title={`Configure ${integration?.name ?? "firewall"}`}
      description="otgen sets up the firewall from its zones, segments and communication policy: VLAN interfaces, firewall policies, application control, IPS and logging.">
      {isLoading || (!opts && !error) ? <div className="py-10 flex justify-center"><Spinner /></div> : error ? (
        <Callout tone="red" title="The firewall cannot be read">{(error as Error).message}</Callout>
      ) : (
        <div className="space-y-5">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Trunk port" hint="The firewall port connected to the nodes' test bridge. The VLANs are created on it.">
              <Select value={opts!.trunk_interface} onChange={(v) => { setOpts({ ...opts!, trunk_interface: v }); setPlan(null); }} placeholder="Choose a port"
                options={setup!.ports.map((p) => ({ value: p.name, label: `${p.name}${p.alias ? ` (${p.alias})` : ""}${p.vlans ? ` - ${p.vlans} VLANs` : ""}` }))} />
            </Field>
            <div className="pt-6"><Switch checked={opts!.send_logs} onChange={(v) => { setOpts({ ...opts!, send_logs: v }); setPlan(null); }}
              label="Send logs to otgen" description="Traffic, application control and IPS logs become evidence in the reports." /></div>
            <div><Switch checked={opts!.ips} onChange={(v) => { setOpts({ ...opts!, ips: v, ips_anomalies: v && opts!.ips_anomalies }); setPlan(null); }}
              label="Virtual patching" description="Block attacks on known vulnerabilities of the simulated devices' vendors and protocols - protection for devices that cannot be updated yet." /></div>
            <div><Switch checked={!!opts!.ips_anomalies} disabled={!opts!.ips} onChange={(v) => { setOpts({ ...opts!, ips_anomalies: v }); setPlan(null); }}
              label="Block suspicious OT operations" description="Restart of the communication stack, listen-only mode and function code scans - blocked everywhere, also where the policy allows the protocol." /></div>
            <div className="md:col-span-2"><Switch checked={!!opts!.strict_apps} onChange={(v) => { setOpts({ ...opts!, strict_apps: v }); setPlan(null); }}
              label="Only allow the expected protocols" description="Application control checks what runs on an allowed port: only Modbus may use 502, only S7 may use 102 and so on, and every allowed protocol only its standard port. HTTPS, SSH, tunnels or unknown data on these ports are blocked. Test it with the scenario template 'Protocol masquerading on OT ports'." /></div>
          </div>
          <Callout tone="blue">
            otgen only manages objects named <span className="mono">otgen-*</span> and never changes anything else. An existing VLAN
            interface with the same VLAN ID on the trunk port is taken over under its name. Every change is shown here first.
          </Callout>

          {!plan ? (
            <div className="flex justify-end">
              <Button variant="primary" disabled={!opts!.trunk_interface} loading={preview.isPending} onClick={() => preview.mutate()}><Eye className="size-4" />Preview changes</Button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <b>Preview:</b>
                <Badge tone="green">{s!.create} to create</Badge><Badge tone="blue">{s!.update} to change</Badge>
                <Badge tone="red">{s!.delete} to delete</Badge><Badge>{s!.keep} unchanged</Badge>
                <button className="ml-auto text-xs text-muted underline cursor-pointer" onClick={() => setShowKeep(!showKeep)}>{showKeep ? "Hide" : "Show"} unchanged</button>
              </div>
              {plan.warnings.map((w) => <Callout key={w} tone="amber"><span className="text-sm">{w}</span></Callout>)}
              <div className="space-y-3 max-h-[45vh] overflow-y-auto pr-1">
                {plan.groups.map((g) => {
                  const rows = g.actions.filter((a) => showKeep || a.op !== "keep");
                  if (!rows.length) return null;
                  return (
                    <div key={g.kind}>
                      <div className="text-xs font-semibold uppercase tracking-wide text-muted mb-1">{g.label}</div>
                      <div className="rounded-lg border border-line divide-y divide-line">
                        {rows.map((a) => (
                          <div key={a.kind + a.name} className="px-3 py-2 text-sm flex gap-3">
                            <Badge tone={OP[a.op].tone} className="shrink-0 w-20 justify-center">{OP[a.op].label}</Badge>
                            <div className="min-w-0">
                              <div><span className="mono text-xs">{a.name}</span> <span className="text-muted">- {a.label}</span></div>
                              {a.changes.length > 0 && <ul className="text-xs text-muted mt-0.5">{a.changes.map((c) => <li key={c} className="mono">{c}</li>)}</ul>}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
                {plan.changes === 0 && <Callout tone="green" title="The firewall already matches the otgen configuration.">Nothing to apply.</Callout>}
              </div>
              {result && (
                <div className="rounded-lg border border-line p-3 space-y-1 text-sm">
                  <div className="font-medium flex items-center gap-2">{result.ok ? <><Check className="size-4 text-emerald-600" />Applied</> : <><AlertTriangle className="size-4 text-red-600" />Stopped at an error</>}</div>
                  <ul className="text-xs space-y-0.5 max-h-40 overflow-y-auto">
                    {result.log.map((st, i) => (
                      <li key={i} className={st.ok ? "text-muted" : "text-red-600"}>
                        {st.ok ? <Check className="inline size-3 mr-1" /> : <X className="inline size-3 mr-1" />}{st.op} {st.kind} <span className="mono">{st.name}</span>{st.error && ` - ${st.error}`}
                      </li>))}
                  </ul>
                  {!result.ok && (
                    <p className="text-xs">Nothing after the failed step was changed, and the policies that were there before are still active.
                      Fix the cause, then use <b>Preview again</b> and apply - otgen continues where it stopped.</p>
                  )}
                  <div className="text-xs">Backup before the change: <a className="text-brand-700 dark:text-brand-300 underline" href={`/api/v1/integrations/${id}/fortigate/backups/${result.backup}`}>{result.backup}</a></div>
                </div>
              )}
              <div className="flex justify-end gap-2">
                <Button variant="ghost" onClick={() => preview.mutate()} loading={preview.isPending}>Preview again</Button>
                {can(me, "admin") ? (
                  <Button variant="primary" disabled={plan.changes === 0 || !!result} onClick={() => setConfirm(true)}><ShieldCheck className="size-4" />Apply to firewall</Button>
                ) : <span className="text-xs text-muted self-center">Applying needs the administrator role.</span>}
              </div>
            </div>
          )}

          {can(me, "admin") && (backups.data?.length ?? 0) > 0 && (
            <details className="text-sm">
              <summary className="cursor-pointer text-muted">Configuration backups ({backups.data!.length})</summary>
              <ul className="mt-2 space-y-1">{backups.data!.map((b) => (
                <li key={b.name} className="flex flex-wrap items-center gap-2 text-xs">
                  <a className="text-brand-700 dark:text-brand-300 underline inline-flex items-center gap-1" href={`/api/v1/integrations/${id}/fortigate/backups/${b.name}`}><Download className="size-3" />{fmtDate(b.created_at)}</a>
                  <span className="text-muted">{Math.round(b.size / 1024)} KB - restore it on the FortiGate under System - Configuration - Restore</span>
                  {b.password && <BackupPassword value={b.password} />}
                </li>))}</ul>
            </details>
          )}
        </div>
      )}
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} title="Apply to the firewall?" confirmLabel="Apply" loading={applyIt.isPending}
        danger={(s?.delete ?? 0) > 0} typeToConfirm={(s?.delete ?? 0) > 0 ? "apply" : undefined} onConfirm={() => applyIt.mutate()}
        message={<div className="space-y-2">
          <p>otgen will create {s?.create ?? 0}, change {s?.update ?? 0} and delete {s?.delete ?? 0} objects on <b>{integration?.name}</b>.</p>
          <p>The complete firewall configuration is saved on this controller first. The new policies are added before the old ones are removed; sessions between the zones can still be interrupted briefly.</p>
        </div>} />
    </Dialog>
  );
}
