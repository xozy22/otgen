import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Check, KeyRound, Network, Server, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Button, Card, Field, Input, Switch, Textarea } from "@/components/ui";
import { get, post, queryClient } from "@/lib/api";
import { cn } from "@/lib/utils";

const STEPS = [
  { title: "Administrator", icon: KeyRound, text: "Create the first account. You can add more users later." },
  { title: "Controller", icon: Server, text: "How nodes reach this controller." },
  { title: "Nodes", icon: Network, text: "How new nodes join." },
  { title: "Safety", icon: ShieldCheck, text: "Which networks otgen may send traffic to." },
];

export function SetupPage() {
  const navigate = useNavigate();
  const { data } = useQuery({ queryKey: ["setup"], queryFn: () => get<any>("/setup/status") });
  const [step, setStep] = useState(0);
  const [finished, setFinished] = useState(false);
  const [form, setForm] = useState({
    admin_username: "admin", admin_password: "", confirm: "", controller_name: "otgen", controller_address: "",
    auto_discovery: true, trusted_lab_mode: false,
    allowed: "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", max_pps: 1000,
  });
  useEffect(() => {
    if (data?.suggested_address && !form.controller_address) setForm((f) => ({ ...f, controller_address: data.suggested_address }));
  }, [data]); // eslint-disable-line
  const set = (k: string, v: unknown) => setForm((f) => ({ ...f, [k]: v }));
  const finish = useMutation({
    mutationFn: () => post("/setup", {
      admin_username: form.admin_username, admin_password: form.admin_password, controller_name: form.controller_name,
      controller_address: form.controller_address || null, auto_discovery: form.auto_discovery,
      trusted_lab_mode: form.trusted_lab_mode,
      safety: { allowed_cidrs: form.allowed.split(/\s+/).filter(Boolean), max_pps_per_flow: Number(form.max_pps) },
    }),
    onSuccess: async () => {
      setFinished(true);
      await queryClient.invalidateQueries();
      navigate("/");
    },
  });
  if (data?.setup_complete && !finished) return <Navigate to="/login" replace />;

  const pwError = form.admin_password && form.admin_password.length < 8 ? "At least 8 characters" :
    form.confirm && form.confirm !== form.admin_password ? "Passwords do not match" : null;
  const canNext = step === 0 ? form.admin_username.length >= 2 && form.admin_password.length >= 8 && form.confirm === form.admin_password : true;

  return (
    <div className="min-h-full flex items-center justify-center p-6 bg-gradient-to-br from-brand-50 via-[var(--bg)] to-[var(--bg)] dark:from-brand-950/30">
      <div className="w-full max-w-3xl">
        <div className="flex items-center gap-3 mb-6">
          <img src="/favicon.svg" className="size-10" alt="" />
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">Welcome to otgen</h1>
            <p className="text-sm text-muted">Four quick steps and the controller is ready. Every setting can be changed later.</p>
          </div>
        </div>
        <Card className="grid md:grid-cols-[220px_1fr] overflow-hidden">
          <ol className="border-b md:border-b-0 md:border-r border-line bg-panel-2/50 p-4 space-y-1">
            {STEPS.map((s, i) => (
              <li key={s.title} className={cn("flex items-center gap-3 rounded-lg px-3 py-2 text-sm", i === step && "bg-panel shadow-sm font-medium")}>
                <span className={cn("flex size-6 items-center justify-center rounded-full text-xs",
                  i < step ? "bg-brand-600 text-white" : i === step ? "bg-brand-500/15 text-brand-700 dark:text-brand-300" : "bg-panel-2 text-muted")}>
                  {i < step ? <Check className="size-3.5" /> : i + 1}
                </span>
                {s.title}
              </li>
            ))}
          </ol>
          <div className="p-6 flex flex-col min-h-[380px]">
            <h2 className="font-semibold text-lg">{STEPS[step].title}</h2>
            <p className="text-sm text-muted mb-5">{STEPS[step].text}</p>
            <div className="flex-1 space-y-4">
              {step === 0 && <>
                <Field label="Username"><Input value={form.admin_username} onChange={(e) => set("admin_username", e.target.value)} autoFocus /></Field>
                <Field label="Password" error={pwError}><Input type="password" value={form.admin_password} onChange={(e) => set("admin_password", e.target.value)} /></Field>
                <Field label="Repeat password"><Input type="password" value={form.confirm} onChange={(e) => set("confirm", e.target.value)} /></Field>
              </>}
              {step === 1 && <>
                <Field label="Controller name" hint="Shown in the browser title and in notifications."><Input value={form.controller_name} onChange={(e) => set("controller_name", e.target.value)} /></Field>
                <Field label="Address used by nodes" hint="Pre-filled with the address you used to open this page. Nodes also find the controller automatically on the same network.">
                  <Input value={form.controller_address} onChange={(e) => set("controller_address", e.target.value)} placeholder="https://10.0.0.5:8443" />
                </Field>
                {data?.tls_fingerprint && (
                  <div className="rounded-lg border border-line bg-panel-2/50 p-3 text-xs">
                    <div className="font-medium mb-1">Controller CA fingerprint (SHA-256)</div>
                    <div className="mono break-all text-muted">{data.tls_fingerprint}</div>
                  </div>
                )}
              </>}
              {step === 2 && <div className="space-y-5">
                <Switch checked={form.auto_discovery} onChange={(v) => set("auto_discovery", v)} label="Automatic discovery"
                  description="Announce the controller on the management network (mDNS) so node appliances connect by themselves." />
                <Switch checked={form.trusted_lab_mode} onChange={(v) => set("trusted_lab_mode", v)} label="Trusted lab mode"
                  description="Adopt new nodes automatically without confirmation. Only use this in an isolated lab." />
                <div className="rounded-lg bg-brand-500/8 border border-brand-500/20 p-3 text-[13px]">
                  New nodes appear on the <b>Nodes</b> page with a pairing code. Compare it with the code on the node's console and click <b>Adopt</b>.
                </div>
              </div>}
              {step === 3 && <>
                <Field label="Allowed target networks" hint="otgen never sends traffic to addresses outside these ranges. One network per line.">
                  <Textarea rows={5} className="mono" value={form.allowed} onChange={(e) => set("allowed", e.target.value)} />
                </Field>
                <Field label="Maximum requests per second per connection" hint="A hard limit to protect real devices.">
                  <Input type="number" min={1} value={form.max_pps} onChange={(e) => set("max_pps", e.target.value)} />
                </Field>
              </>}
              {finish.error && <p className="text-sm text-red-600">{(finish.error as Error).message}</p>}
            </div>
            <div className="flex justify-between pt-6">
              <Button variant="ghost" onClick={() => setStep((s) => s - 1)} disabled={step === 0}><ArrowLeft className="size-4" />Back</Button>
              {step < STEPS.length - 1
                ? <Button variant="primary" disabled={!canNext} onClick={() => setStep((s) => s + 1)}>Continue<ArrowRight className="size-4" /></Button>
                : <Button variant="primary" loading={finish.isPending} onClick={() => finish.mutate()}>Finish setup<Check className="size-4" /></Button>}
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
