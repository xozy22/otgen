import { useMutation, useQuery } from "@tanstack/react-query";
import { Copy, Download, FileUp, LayoutTemplate, MoreHorizontal, Play, Plus, Trash2, Workflow } from "lucide-react";
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { Button, Card, ConfirmDialog, Dialog, EmptyState, Field, Input, Menu, PageHeader, PageLoader, Select } from "@/components/ui";
import { ApiError, api, del, get, post, queryClient } from "@/lib/api";
import type { Issue, Scenario, Segment } from "@/lib/types";
import { ago, cn } from "@/lib/utils";

interface Template { id: string; name: string; description: string; segments: string[]; devices: number; connections: number }

export function useStartRun() {
  const navigate = useNavigate();
  return useMutation({
    mutationFn: (args: { scenario_id: string; duration_s?: number | null }) => post<{ id: string }>("/runs", args),
    onSuccess: (run) => { toast.success("Run started."); navigate(`/runs/${run.id}`); },
    onError: (e: Error) => {
      if (e instanceof ApiError && e.details && typeof e.details === "object" && "issues" in (e.details as object)) {
        const issues = (e.details as { issues: Issue[] }).issues.filter((i) => i.level === "error");
        toast.error("The scenario cannot start yet", { description: issues.map((i) => i.message).join("\n") });
      } else toast.error(e.message);
    },
  });
}

function NewScenarioDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const [mode, setMode] = useState<"template" | "blank">("template");
  const [name, setName] = useState("");
  const [templateId, setTemplateId] = useState<string | null>(null);
  const [map, setMap] = useState<Record<string, string>>({});
  const { data: templates } = useQuery({ queryKey: ["templates"], queryFn: () => get<Template[]>("/templates"), enabled: open });
  const { data: segments } = useQuery({ queryKey: ["segments"], queryFn: () => get<Segment[]>("/segments"), enabled: open });
  const tpl = templates?.find((t) => t.id === templateId);
  const create = useMutation({
    mutationFn: () => mode === "blank"
      ? post<Scenario>("/scenarios", { name: name || "New scenario", spec: { devices: [], connections: [], phases: [], warmup_s: 0 } })
      : post<Scenario>("/scenarios/from-template", { template_id: templateId, name: name || undefined, segment_map: map }),
    onSuccess: (s) => { queryClient.invalidateQueries({ queryKey: ["scenarios"] }); onOpenChange(false); navigate(`/scenarios/${s.id}`); },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New scenario" wide
      footer={<Button variant="primary" onClick={() => create.mutate()} loading={create.isPending} disabled={mode === "template" && !templateId}>Create</Button>}>
      <div className="space-y-5">
        <div className="grid grid-cols-2 gap-3">
          {([["template", "From a template", "Ready-made devices and traffic - fastest start.", LayoutTemplate], ["blank", "Blank canvas", "Start empty and drag devices in.", Plus]] as const).map(([k, t, d, Icon]) => (
            <button key={k} onClick={() => setMode(k)} className={cn("rounded-xl border p-4 text-left cursor-pointer transition", mode === k ? "border-brand-500 ring-3 ring-brand-500/15" : "border-line hover:bg-panel-2")}>
              <Icon className="size-5 text-brand-600 mb-2" /><div className="font-medium text-sm">{t}</div><div className="text-xs text-muted">{d}</div>
            </button>
          ))}
        </div>
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} placeholder={tpl?.name ?? "New scenario"} /></Field>
        {mode === "template" && (
          <>
            <div className="grid gap-2 sm:grid-cols-2">
              {templates?.map((t) => (
                <button key={t.id} onClick={() => { setTemplateId(t.id); setMap({}); }} className={cn("rounded-xl border p-3 text-left cursor-pointer", templateId === t.id ? "border-brand-500 bg-brand-500/5" : "border-line hover:bg-panel-2")}>
                  <div className="font-medium text-sm">{t.name}</div>
                  <div className="text-xs text-muted mt-0.5">{t.description}</div>
                  <div className="text-xs text-muted mt-1.5">{t.devices} devices - {t.connections} connections</div>
                </button>
              ))}
            </div>
            {tpl && (
              <div className="rounded-xl border border-line p-4 space-y-3">
                <div className="text-sm font-medium">Where should the devices go?</div>
                {!segments?.length && <p className="text-xs text-amber-600">No segments yet - you can assign them later in the editor.</p>}
                {tpl.segments.map((seg) => (
                  <div key={seg} className="flex items-center justify-between gap-3">
                    <span className="text-sm">{seg}</span>
                    <Select className="w-64" value={map[seg] ?? ""} onChange={(v) => setMap({ ...map, [seg]: v })} placeholder="Choose segment"
                      options={(segments ?? []).map((s) => ({ value: s.id, label: `${s.name} (${s.cidr})` }))} />
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </Dialog>
  );
}

export function ScenariosPage() {
  const navigate = useNavigate();
  const fileRef = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [deleting, setDeleting] = useState<Scenario | null>(null);
  const { data, isLoading } = useQuery({ queryKey: ["scenarios"], queryFn: () => get<Scenario[]>("/scenarios") });
  const start = useStartRun();
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["scenarios"] });
  const importFile = async (file: File) => {
    try {
      const doc = JSON.parse(await file.text());
      const s = await post<Scenario>("/scenarios/import", doc);
      refresh();
      navigate(`/scenarios/${s.id}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Import failed");
    }
  };
  const download = async (s: Scenario) => {
    const text = await api<string>(`/scenarios/${s.id}/export`);
    const blob = new Blob([typeof text === "string" ? text : JSON.stringify(text, null, 2)], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `${s.name}.otgen.json` });
    a.click();
  };
  if (isLoading) return <PageLoader />;
  return (
    <div className="p-6 max-w-7xl mx-auto">
      <PageHeader title="Scenarios" description="Devices, connections and expected results - built visually." icon={<Workflow className="size-5" />}
        actions={<>
          <input ref={fileRef} type="file" accept=".json" className="hidden" onChange={(e) => e.target.files?.[0] && importFile(e.target.files[0])} />
          <Button onClick={() => fileRef.current?.click()}><FileUp className="size-4" />Import</Button>
          <Button variant="primary" onClick={() => setOpen(true)}><Plus className="size-4" />New scenario</Button>
        </>} />
      {!data?.length ? (
        <Card><EmptyState icon={<Workflow className="size-5" />} title="No scenarios yet" description="A scenario describes which simulated devices exist and how they talk to each other."
          action={<Button variant="primary" onClick={() => setOpen(true)}>Create your first scenario</Button>} /></Card>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {data.map((s) => (
            <Card key={s.id} className="p-4 flex flex-col hover:border-brand-500/50 transition">
              <div className="flex items-start justify-between gap-2">
                <Link to={`/scenarios/${s.id}`} className="font-semibold hover:text-brand-700 dark:hover:text-brand-300">{s.name}</Link>
                <Menu trigger={<Button size="icon" variant="ghost" aria-label="More"><MoreHorizontal className="size-4" /></Button>} items={[
                  { label: "Duplicate", icon: <Copy className="size-4" />, onSelect: async () => { await post(`/scenarios/${s.id}/clone`); refresh(); } },
                  { label: "Export", icon: <Download className="size-4" />, onSelect: () => download(s) },
                  "sep",
                  { label: "Delete", icon: <Trash2 className="size-4" />, danger: true, onSelect: () => setDeleting(s) },
                ]} />
              </div>
              <p className="text-sm text-muted line-clamp-2 mt-1 min-h-10">{s.description || "No description"}</p>
              <div className="mt-3 flex items-center gap-4 text-xs text-muted">
                <span>{s.devices} devices</span><span>{s.connections} connections</span><span>v{s.version}</span><span className="ml-auto">{ago(s.updated_at)}</span>
              </div>
              <div className="mt-4 flex gap-2">
                <Button size="sm" className="flex-1" onClick={() => navigate(`/scenarios/${s.id}`)}>Open editor</Button>
                <Button size="sm" variant="primary" onClick={() => start.mutate({ scenario_id: s.id })} loading={start.isPending && start.variables?.scenario_id === s.id}>
                  <Play className="size-3.5" />Start
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}
      <NewScenarioDialog open={open} onOpenChange={setOpen} />
      <ConfirmDialog open={!!deleting} onOpenChange={() => setDeleting(null)} title="Delete scenario" danger confirmLabel="Delete"
        message={<>Delete <b>{deleting?.name}</b>? Past runs keep their results.</>}
        onConfirm={async () => { await del(`/scenarios/${deleting!.id}`); setDeleting(null); refresh(); }} />
    </div>
  );
}
