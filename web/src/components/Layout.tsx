import { useMutation, useQuery } from "@tanstack/react-query";
import { Command } from "cmdk";
import {
  Activity, BookOpen, CalendarClock, Camera, ChevronsUpDown, FileText, Gauge, KeyRound, LayoutGrid, LogOut,
  Menu as MenuIcon, Monitor, Moon, Network, OctagonX, Plug, Search, Server, Settings, ShieldCheck, Stethoscope, Sun,
  Waypoints, Workflow, X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { get, post } from "@/lib/api";
import { useEventStatus } from "@/lib/events";
import type { Me, Run } from "@/lib/types";
import { cn } from "@/lib/utils";
import { ErrorBoundary } from "./ErrorBoundary";
import { Button, ConfirmDialog, Kbd, Menu } from "./ui";

const NAV = [
  { group: "Operate", items: [
    { to: "/", label: "Dashboard", icon: Gauge, end: true },
    { to: "/scenarios", label: "Scenarios", icon: Workflow },
    { to: "/runs", label: "Runs", icon: Activity },
  ] },
  { group: "Infrastructure", items: [
    { to: "/nodes", label: "Nodes", icon: Server },
    { to: "/networks", label: "Networks", icon: Network },
    { to: "/topology", label: "Topology", icon: Waypoints },
  ] },
  { group: "Verify", items: [
    { to: "/policy", label: "Policy", icon: ShieldCheck },
    { to: "/captures", label: "Captures", icon: Camera },
    { to: "/logs", label: "Logs", icon: FileText },
  ] },
  { group: "Configure", items: [
    { to: "/library", label: "Library", icon: BookOpen },
    { to: "/schedules", label: "Schedules", icon: CalendarClock },
    { to: "/integrations", label: "Integrations", icon: Plug },
    { to: "/doctor", label: "Doctor", icon: Stethoscope },
    { to: "/settings", label: "Settings", icon: Settings },
  ] },
];

export function useTheme() {
  const [theme, setTheme] = useState<string>(() => localStorage.getItem("otgen-theme") ?? "system");
  useEffect(() => {
    localStorage.setItem("otgen-theme", theme);
    const dark = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
  }, [theme]);
  return [theme, setTheme] as const;
}

export function useMe() {
  return useQuery({ queryKey: ["me"], queryFn: () => get<Me>("/auth/me"), staleTime: 60_000 });
}

export function can(me: Me | undefined, role: Me["role"]) {
  const order = ["viewer", "operator", "engineer", "admin"];
  return !!me && order.indexOf(me.role) >= order.indexOf(role);
}

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { data: overview } = useQuery({ queryKey: ["overview"], queryFn: () => get<any>("/overview"), refetchInterval: 15000 });
  const pending = overview?.nodes?.pending ?? 0;
  const active = overview?.active_runs?.length ?? 0;
  return (
    <nav className="flex h-full flex-col gap-5 overflow-y-auto px-3 py-4">
      <div className="flex items-center gap-2.5 px-2">
        <img src="/favicon.svg" className="size-8" alt="" />
        <div>
          <div className="font-semibold leading-tight tracking-tight">otgen</div>
          <div className="text-[11px] text-muted leading-tight">OT Traffic Generator</div>
        </div>
      </div>
      {NAV.map((g) => (
        <div key={g.group}>
          <div className="px-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-muted">{g.group}</div>
          <div className="space-y-0.5">
            {g.items.map((it) => (
              <NavLink key={it.to} to={it.to} end={it.end} onClick={onNavigate}
                className={({ isActive }) => cn(
                  "flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-sm transition",
                  isActive ? "bg-brand-500/10 text-brand-700 dark:text-brand-300 font-medium" : "text-muted hover:bg-panel-2 hover:text-[var(--text)]",
                )}>
                <it.icon className="size-4" />
                <span className="flex-1">{it.label}</span>
                {it.to === "/nodes" && pending > 0 && <span className="rounded-full bg-amber-500 px-1.5 text-[11px] font-semibold text-white">{pending}</span>}
                {it.to === "/runs" && active > 0 && <span className="rounded-full bg-brand-600 px-1.5 text-[11px] font-semibold text-white">{active}</span>}
              </NavLink>
            ))}
          </div>
        </div>
      ))}
    </nav>
  );
}

function CommandPalette({ open, setOpen }: { open: boolean; setOpen: (o: boolean) => void }) {
  const navigate = useNavigate();
  const { data: scenarios } = useQuery({ queryKey: ["scenarios"], queryFn: () => get<any[]>("/scenarios"), enabled: open });
  const { data: nodes } = useQuery({ queryKey: ["nodes"], queryFn: () => get<any[]>("/nodes"), enabled: open });
  const go = (to: string) => { setOpen(false); navigate(to); };
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[70] flex items-start justify-center bg-slate-950/40 pt-[12vh]" onClick={() => setOpen(false)}>
      <Command className="w-full max-w-xl overflow-hidden rounded-2xl border border-line bg-panel shadow-2xl" onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
        <div className="flex items-center gap-2 border-b border-line px-4">
          <Search className="size-4 text-muted" />
          <Command.Input autoFocus placeholder="Search pages, scenarios, nodes..." className="h-12 flex-1 bg-transparent text-sm outline-none" />
        </div>
        <Command.List className="max-h-96 overflow-y-auto p-2 text-sm [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-muted">
          <Command.Empty className="p-4 text-center text-muted">No results.</Command.Empty>
          <Command.Group heading="Pages">
            {NAV.flatMap((g) => g.items).map((it) => (
              <Command.Item key={it.to} onSelect={() => go(it.to)} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-2 data-[selected=true]:bg-panel-2">
                <it.icon className="size-4 text-muted" />{it.label}
              </Command.Item>
            ))}
          </Command.Group>
          {!!scenarios?.length && (
            <Command.Group heading="Scenarios">
              {scenarios.map((s) => (
                <Command.Item key={s.id} value={`scenario ${s.name}`} onSelect={() => go(`/scenarios/${s.id}`)} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-2 data-[selected=true]:bg-panel-2">
                  <Workflow className="size-4 text-muted" />{s.name}
                </Command.Item>
              ))}
            </Command.Group>
          )}
          {!!nodes?.length && (
            <Command.Group heading="Nodes">
              {nodes.map((n) => (
                <Command.Item key={n.id} value={`node ${n.name}`} onSelect={() => go(`/nodes/${n.id}`)} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-2 data-[selected=true]:bg-panel-2">
                  <Server className="size-4 text-muted" />{n.name}
                </Command.Item>
              ))}
            </Command.Group>
          )}
        </Command.List>
      </Command>
    </div>
  );
}

export function Layout() {
  const [theme, setTheme] = useTheme();
  const [palette, setPalette] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [stopOpen, setStopOpen] = useState(false);
  const { data: me } = useMe();
  const status = useEventStatus();
  const navigate = useNavigate();
  const location = useLocation();
  const { data: runs } = useQuery({ queryKey: ["runs", "active"], queryFn: () => get<Run[]>("/runs?limit=20"), refetchInterval: 10000 });
  const activeRuns = (runs ?? []).filter((r) => ["deploying", "running", "stopping"].includes(r.status));

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => setMobileNav(false), [location.pathname]);

  const stop = useMutation({
    mutationFn: () => post<{ nodes: number }>("/emergency-stop"),
    onSuccess: (d) => { toast.success(`Emergency stop sent to ${d.nodes} node(s).`); setStopOpen(false); },
    onError: (e: Error) => toast.error(e.message),
  });
  const logout = async () => { await post("/auth/logout"); location.pathname = "/login"; navigate("/login"); };

  return (
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 border-r border-line bg-panel lg:block"><Sidebar /></aside>
      {mobileNav && (
        <div className="fixed inset-0 z-50 bg-slate-950/40 lg:hidden" onClick={() => setMobileNav(false)}>
          <aside className="h-full w-64 bg-panel border-r border-line" onClick={(e) => e.stopPropagation()}>
            <Sidebar onNavigate={() => setMobileNav(false)} />
          </aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-panel/80 px-4 backdrop-blur">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setMobileNav(true)} aria-label="Open navigation">
            {mobileNav ? <X className="size-4" /> : <MenuIcon className="size-4" />}
          </Button>
          <button onClick={() => setPalette(true)} className="flex h-9 w-full max-w-sm items-center gap-2 rounded-lg border border-line bg-app px-3 text-sm text-muted hover:border-brand-500/50 cursor-pointer">
            <Search className="size-4" /><span className="flex-1 text-left">Search...</span><Kbd>Ctrl K</Kbd>
          </button>
          <div className="ml-auto flex items-center gap-2">
            {status !== "open" && <span className="hidden sm:inline text-xs text-amber-600">Reconnecting live updates...</span>}
            {activeRuns.length > 0 && (
              <button onClick={() => navigate(activeRuns.length === 1 ? `/runs/${activeRuns[0].id}` : "/runs")}
                className="hidden sm:flex items-center gap-2 rounded-lg bg-brand-500/10 px-3 h-9 text-sm font-medium text-brand-700 dark:text-brand-300 cursor-pointer">
                <span className="relative flex size-2"><span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-brand-500 opacity-60" /><span className="relative size-2 rounded-full bg-brand-500" /></span>
                {activeRuns.length} running
              </button>
            )}
            <Button variant="danger" size="sm" onClick={() => setStopOpen(true)} title="Stop all traffic on all nodes immediately">
              <OctagonX className="size-4" /><span className="hidden sm:inline">Emergency stop</span>
            </Button>
            <Menu
              trigger={<Button variant="ghost" size="icon" aria-label="Theme">{theme === "dark" ? <Moon className="size-4" /> : theme === "light" ? <Sun className="size-4" /> : <Monitor className="size-4" />}</Button>}
              items={[
                { label: "Light", icon: <Sun className="size-4" />, onSelect: () => setTheme("light") },
                { label: "Dark", icon: <Moon className="size-4" />, onSelect: () => setTheme("dark") },
                { label: "System", icon: <Monitor className="size-4" />, onSelect: () => setTheme("system") },
              ]}
            />
            <Menu
              trigger={<button className="flex items-center gap-2 rounded-lg px-2 h-9 hover:bg-panel-2 cursor-pointer">
                <span className="flex size-7 items-center justify-center rounded-full bg-brand-600 text-xs font-semibold text-white uppercase">{me?.username?.[0] ?? "?"}</span>
                <span className="hidden md:block text-left text-sm leading-tight">{me?.username}<span className="block text-[11px] text-muted capitalize">{me?.role}</span></span>
                <ChevronsUpDown className="size-3.5 text-muted" />
              </button>}
              items={[
                { label: "Account & API tokens", icon: <KeyRound className="size-4" />, onSelect: () => navigate("/settings?tab=account") },
                { label: "Audit log", icon: <LayoutGrid className="size-4" />, onSelect: () => navigate("/settings?tab=audit"), disabled: !can(me, "admin") },
                "sep",
                { label: "Sign out", icon: <LogOut className="size-4" />, onSelect: logout },
              ]}
            />
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto">
          <ErrorBoundary key={location.pathname}>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
      <CommandPalette open={palette} setOpen={setPalette} />
      <ConfirmDialog open={stopOpen} onOpenChange={setStopOpen} title="Emergency stop" danger confirmLabel="Stop everything"
        loading={stop.isPending} onConfirm={() => stop.mutate()}
        message={<>All traffic on <b>all nodes</b> stops immediately and every active run is aborted. Simulated devices are removed.</>} />
    </div>
  );
}
