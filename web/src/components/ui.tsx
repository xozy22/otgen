import { Dialog as D, Tabs as T, Tooltip as TT, Switch as SW, DropdownMenu as DM } from "radix-ui";
import { ChevronDown, Info, Loader2, X } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";

// ------------------------------------------------------------------------------------------- Button
type Variant = "primary" | "secondary" | "ghost" | "danger" | "outline";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-brand-600 text-white hover:bg-brand-700 shadow-sm",
  secondary: "bg-panel-2 hover:brightness-95 dark:hover:brightness-125 border border-line",
  outline: "border border-line hover:bg-panel-2",
  ghost: "hover:bg-panel-2",
  danger: "bg-red-600 text-white hover:bg-red-700 shadow-sm",
};

export const Button = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" | "icon"; loading?: boolean }
>(({ className, variant = "secondary", size = "md", loading, children, disabled, ...props }, ref) => (
  <button
    ref={ref}
    disabled={disabled || loading}
    className={cn(
      "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-all disabled:opacity-50 disabled:pointer-events-none focus-visible:outline-2 focus-visible:outline-brand-500 cursor-pointer whitespace-nowrap",
      size === "sm" && "h-8 px-3 text-[13px]",
      size === "md" && "h-9 px-4 text-sm",
      size === "icon" && "h-8 w-8",
      VARIANTS[variant],
      className,
    )}
    {...props}
  >
    {loading && <Loader2 className="size-4 animate-spin" />}
    {children}
  </button>
));
Button.displayName = "Button";

// ------------------------------------------------------------------------------------------- Card
export function Card({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("bg-panel border border-line rounded-xl shadow-[0_1px_2px_rgba(0,0,0,0.04)]", className)} {...p} />;
}

export function CardHeader({ title, description, actions, className }: {
  title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; className?: string;
}) {
  return (
    <div className={cn("flex items-start justify-between gap-4 px-5 pt-4 pb-3", className)}>
      <div className="min-w-0">
        <h3 className="font-semibold text-[15px]">{title}</h3>
        {description && <p className="text-muted text-[13px] mt-0.5">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

// ------------------------------------------------------------------------------------------- Badge
const TONES = {
  neutral: "bg-slate-500/10 text-slate-600 dark:text-slate-300",
  green: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
  red: "bg-red-500/12 text-red-700 dark:text-red-300",
  amber: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
  blue: "bg-sky-500/12 text-sky-700 dark:text-sky-300",
  brand: "bg-brand-500/12 text-brand-700 dark:text-brand-300",
  violet: "bg-violet-500/12 text-violet-700 dark:text-violet-300",
};
export type Tone = keyof typeof TONES;
export function Badge({ tone = "neutral", className, children, dot }: {
  tone?: Tone; className?: string; children: React.ReactNode; dot?: boolean;
}) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[12px] font-medium whitespace-nowrap", TONES[tone], className)}>
      {dot && <span className="size-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}

export function statusTone(status: string): Tone {
  if (["pass", "completed", "online", "ok", "running", "adopted", "done", "allow", "allow_nat"].includes(status)) return "green";
  if (["fail", "failed", "error", "aborted", "offline", "rejected", "block_drop", "block_reject", "return_path_blocked"].includes(status)) return "red";
  if (["inconclusive", "warning", "stopping", "deploying", "evaluating", "pending", "intermittent", "block_protocol", "uploading", "requested"].includes(status)) return "amber";
  if (["info", "observed"].includes(status)) return "blue";
  return "neutral";
}

export function StatusDot({ status, pulse }: { status: "online" | "offline" | "pending" | "warning"; pulse?: boolean }) {
  const color = { online: "bg-emerald-500", offline: "bg-slate-400", pending: "bg-amber-500", warning: "bg-amber-500" }[status];
  return (
    <span className="relative inline-flex size-2.5">
      {pulse && <span className={cn("absolute inline-flex h-full w-full animate-ping rounded-full opacity-60", color)} />}
      <span className={cn("relative inline-flex size-2.5 rounded-full", color)} />
    </span>
  );
}

// ------------------------------------------------------------------------------------------- Inputs
const inputCls =
  "h-9 w-full rounded-lg border border-line bg-panel px-3 text-sm outline-none transition focus:border-brand-500 focus:ring-3 focus:ring-brand-500/15 placeholder:text-muted disabled:opacity-60";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...p }, ref) => <input ref={ref} className={cn(inputCls, className)} {...p} />,
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...p }, ref) => <textarea ref={ref} className={cn(inputCls, "h-auto py-2 min-h-20", className)} {...p} />,
);
Textarea.displayName = "Textarea";

export function Select({ value, onChange, options, className, placeholder, disabled }: {
  value: string | undefined | null; onChange: (v: string) => void; className?: string; placeholder?: string;
  options: { value: string; label: string; disabled?: boolean }[]; disabled?: boolean;
}) {
  return (
    <div className={cn("relative block w-full", className)}>
      <select
        value={value ?? ""}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
        className={cn(inputCls, "pr-9 appearance-none cursor-pointer hover:border-slate-400 disabled:cursor-not-allowed", className, "w-full")}
      >
        {placeholder !== undefined && <option value="">{placeholder}</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>
        ))}
      </select>
      <ChevronDown aria-hidden className="pointer-events-none absolute right-2.5 top-1/2 size-4 -translate-y-1/2 text-muted" />
    </div>
  );
}

export function Field({ label, hint, error, children, className }: {
  label: React.ReactNode; hint?: React.ReactNode; error?: string | null; children: React.ReactNode; className?: string;
}) {
  return (
    <label className={cn("block space-y-1.5", className)}>
      <span className="text-[13px] font-medium">{label}</span>
      {children}
      {error ? <span className="block text-xs text-red-600">{error}</span> : hint ? <span className="block text-xs text-muted">{hint}</span> : null}
    </label>
  );
}

export function Switch({ checked, onChange, label, description, disabled }: {
  checked: boolean; onChange: (v: boolean) => void; label?: React.ReactNode; description?: React.ReactNode; disabled?: boolean;
}) {
  return (
    <label className="flex items-start justify-between gap-4 cursor-pointer">
      {(label || description) && (
        <span>
          {label && <span className="block text-sm font-medium">{label}</span>}
          {description && <span className="block text-xs text-muted mt-0.5">{description}</span>}
        </span>
      )}
      <SW.Root
        checked={checked}
        disabled={disabled}
        onCheckedChange={onChange}
        className="relative h-5 w-9 shrink-0 rounded-full bg-slate-300 dark:bg-slate-600 transition data-[state=checked]:bg-brand-600 mt-0.5"
      >
        <SW.Thumb className="block size-4 translate-x-0.5 rounded-full bg-white shadow transition data-[state=checked]:translate-x-[18px]" />
      </SW.Root>
    </label>
  );
}

// ------------------------------------------------------------------------------------------- Dialog
export function Dialog({ open, onOpenChange, title, description, children, footer, wide }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: React.ReactNode; description?: React.ReactNode;
  children: React.ReactNode; footer?: React.ReactNode; wide?: boolean | "xl";
}) {
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-slate-950/40 backdrop-blur-[2px] data-[state=open]:animate-in" />
        <D.Content
          className={cn(
            "fixed left-1/2 top-1/2 z-50 -translate-x-1/2 -translate-y-1/2 w-[calc(100vw-2rem)] max-h-[calc(100vh-2rem)] flex flex-col bg-panel border border-line rounded-2xl shadow-2xl",
            wide === "xl" ? "max-w-5xl" : wide ? "max-w-3xl" : "max-w-lg",
          )}
        >
          <div className="flex items-start justify-between gap-4 px-6 pt-5 pb-3">
            <div>
              <D.Title className="text-lg font-semibold">{title}</D.Title>
              {description ? <D.Description className="text-sm text-muted mt-1">{description}</D.Description> : <D.Description className="sr-only">{String(title)}</D.Description>}
            </div>
            <D.Close className="rounded-md p-1 text-muted hover:bg-panel-2 cursor-pointer" aria-label="Close"><X className="size-4" /></D.Close>
          </div>
          <div className="px-6 pb-4 overflow-y-auto">{children}</div>
          {footer && <div className="flex justify-end gap-2 px-6 py-4 border-t border-line">{footer}</div>}
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

export function ConfirmDialog({ open, onOpenChange, title, message, confirmLabel = "Confirm", danger, typeToConfirm, onConfirm, loading }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: string; message: React.ReactNode; confirmLabel?: string;
  danger?: boolean; typeToConfirm?: string; onConfirm: () => void; loading?: boolean;
}) {
  const [typed, setTyped] = React.useState("");
  React.useEffect(() => setTyped(""), [open]);
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={title}
      footer={<>
        <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
        <Button variant={danger ? "danger" : "primary"} loading={loading} disabled={!!typeToConfirm && typed !== typeToConfirm} onClick={onConfirm}>{confirmLabel}</Button>
      </>}>
      <div className="text-sm space-y-3">
        <div>{message}</div>
        {typeToConfirm && (
          <Field label={<>Type <span className="mono font-semibold">{typeToConfirm}</span> to confirm</>}>
            <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
          </Field>
        )}
      </div>
    </Dialog>
  );
}

// ------------------------------------------------------------------------------------------- Tabs
export function Tabs({ value, onValueChange, tabs, className }: {
  value: string; onValueChange: (v: string) => void; className?: string;
  tabs: { value: string; label: React.ReactNode; count?: number }[];
}) {
  return (
    <T.Root value={value} onValueChange={onValueChange}>
      <T.List className={cn("flex gap-1 border-b border-line overflow-x-auto", className)}>
        {tabs.map((t) => (
          <T.Trigger key={t.value} value={t.value}
            className="relative px-3 py-2 text-sm text-muted hover:text-[var(--text)] data-[state=active]:text-[var(--text)] data-[state=active]:font-medium cursor-pointer whitespace-nowrap after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full data-[state=active]:after:bg-brand-500">
            {t.label}
            {t.count !== undefined && <span className="ml-1.5 rounded-full bg-panel-2 px-1.5 text-[11px]">{t.count}</span>}
          </T.Trigger>
        ))}
      </T.List>
    </T.Root>
  );
}

// ------------------------------------------------------------------------------------------- Tooltip
export function Tip({ content, children, side = "top" }: { content: React.ReactNode; children: React.ReactNode; side?: "top" | "bottom" | "left" | "right" }) {
  return (
    <TT.Provider delayDuration={250}>
      <TT.Root>
        <TT.Trigger asChild>{children}</TT.Trigger>
        <TT.Portal>
          <TT.Content side={side} sideOffset={6} className="z-[60] max-w-xs rounded-lg bg-slate-900 px-2.5 py-1.5 text-xs text-white shadow-lg">
            {content}
          </TT.Content>
        </TT.Portal>
      </TT.Root>
    </TT.Provider>
  );
}

export function HelpTip({ children }: { children: React.ReactNode }) {
  return (
    <Tip content={children}>
      <Info className="inline size-3.5 text-muted cursor-help align-[-2px]" />
    </Tip>
  );
}

// ------------------------------------------------------------------------------------------- Menu
export function Menu({ trigger, items, align = "end" }: {
  trigger: React.ReactNode; align?: "start" | "end";
  items: ({ label: React.ReactNode; onSelect: () => void; danger?: boolean; icon?: React.ReactNode; disabled?: boolean } | "sep")[];
}) {
  return (
    <DM.Root>
      <DM.Trigger asChild>{trigger}</DM.Trigger>
      <DM.Portal>
        <DM.Content align={align} sideOffset={6} className="z-50 min-w-44 rounded-xl border border-line bg-panel p-1 shadow-xl">
          {items.map((it, i) =>
            it === "sep" ? (
              <DM.Separator key={i} className="my-1 h-px bg-[var(--border)]" />
            ) : (
              <DM.Item key={i} disabled={it.disabled} onSelect={it.onSelect}
                className={cn("flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 text-sm outline-none data-[highlighted]:bg-panel-2 data-[disabled]:opacity-50", it.danger && "text-red-600")}>
                {it.icon}
                {it.label}
              </DM.Item>
            ),
          )}
        </DM.Content>
      </DM.Portal>
    </DM.Root>
  );
}

// ------------------------------------------------------------------------------------------- misc
export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-5 animate-spin text-muted", className)} />;
}

export function PageLoader() {
  return <div className="flex h-64 items-center justify-center"><Spinner /></div>;
}

export function EmptyState({ icon, title, description, action, className }: {
  icon?: React.ReactNode; title: string; description?: React.ReactNode; action?: React.ReactNode; className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center text-center py-14 px-6", className)}>
      {icon && <div className="mb-4 flex size-12 items-center justify-center rounded-2xl bg-brand-500/10 text-brand-600 dark:text-brand-300">{icon}</div>}
      <h3 className="font-semibold">{title}</h3>
      {description && <p className="mt-1 max-w-md text-sm text-muted">{description}</p>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function PageHeader({ title, description, actions, icon }: {
  title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; icon?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
      <div className="flex items-center gap-3 min-w-0">
        {icon && <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-brand-500/10 text-brand-600 dark:text-brand-300">{icon}</div>}
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="text-sm text-muted mt-0.5">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Stat({ label, value, sub, tone, icon }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: Tone; icon?: React.ReactNode }) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between text-[13px] text-muted">{label}{icon}</div>
      <div className={cn("mt-1.5 text-2xl font-semibold tabular-nums", tone === "red" && "text-red-600", tone === "green" && "text-emerald-600")}>{value}</div>
      {sub && <div className="text-xs text-muted mt-1">{sub}</div>}
    </Card>
  );
}

export function Table({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="w-full text-sm [&_th]:px-4 [&_th]:py-2.5 [&_th]:text-left [&_th]:font-medium [&_th]:text-muted [&_th]:text-[12px] [&_th]:uppercase [&_th]:tracking-wide [&_td]:px-4 [&_td]:py-2.5 [&_tbody_tr]:border-t [&_tbody_tr]:border-line [&_tbody_tr:hover]:bg-panel-2/60">
        {children}
      </table>
    </div>
  );
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="rounded border border-line bg-panel-2 px-1.5 py-0.5 text-[11px] font-mono text-muted">{children}</kbd>;
}

export function Callout({ tone = "blue", title, children, action }: { tone?: Tone; title?: React.ReactNode; children?: React.ReactNode; action?: React.ReactNode }) {
  const border = { neutral: "border-slate-400/30", green: "border-emerald-500/30", red: "border-red-500/30", amber: "border-amber-500/40", blue: "border-sky-500/30", brand: "border-brand-500/30", violet: "border-violet-500/30" }[tone];
  return (
    <div className={cn("flex items-start justify-between gap-4 rounded-xl border px-4 py-3 text-sm", TONES[tone].split(" ")[0], border)}>
      <div>
        {title && <div className="font-medium">{title}</div>}
        {children && <div className="text-[13px] opacity-90 mt-0.5">{children}</div>}
      </div>
      {action}
    </div>
  );
}
