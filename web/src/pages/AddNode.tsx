import { useMutation, useQuery } from "@tanstack/react-query";
import { Copy, Download, Terminal, Upload } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { Button, Callout, Dialog, Field, Input, Spinner, Tabs } from "@/components/ui";
import { can, useMe } from "@/components/Layout";
import { ApiError, get, post, queryClient } from "@/lib/api";
import { bytes, fmtDate } from "@/lib/utils";

type ApplianceInfo = {
  node_image: null | { size: number; virtual_size: number | null; sha256: string; uploaded_at: string; uploaded_by: string; original_name: string };
  formats: string[];
  convert_supported: boolean;
  seed_supported: boolean;
  agent_package: boolean;
  controller_url: string;
  fingerprint: string | null;
};

type ProxmoxForm = {
  name: string; vmid: string; storage: string; mgmt_bridge: string; trunk_bridge: string;
  address: string; gateway: string; dns: string; memory_mb: string;
};

const STORE_KEY = "otgen.addnode";
const DEFAULTS = { storage: "local-lvm", mgmt_bridge: "vmbr0", trunk_bridge: "" };

function remembered(): typeof DEFAULTS {
  try {
    return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(STORE_KEY) ?? "{}") };
  } catch {
    return DEFAULTS;
  }
}

function nextName(existing: string[]): string {
  for (let i = 1; ; i++) if (!existing.includes(`otgen-node-${i}`)) return `otgen-node-${i}`;
}

export function AddNodeDialog({ open, onOpenChange, existingNames }: {
  open: boolean; onOpenChange: (o: boolean) => void; existingNames: string[];
}) {
  const { data: me } = useMe();
  const { data: info, isLoading } = useQuery({ queryKey: ["appliance"], queryFn: () => get<ApplianceInfo>("/appliance"), enabled: open });
  const [tab, setTab] = useState("proxmox");
  const image = info?.node_image;

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Add a node" wide
      description="A node is a small Linux VM that runs the simulated devices. This controller provides it ready to use.">
      {isLoading || !info ? <div className="py-10 flex justify-center"><Spinner /></div> : !image ? (
        <NoImage admin={can(me, "admin")} />
      ) : (
        <div className="space-y-4">
          <Tabs value={tab} onValueChange={setTab} tabs={[
            { value: "proxmox", label: "Proxmox VE" },
            { value: "other", label: "Other hypervisor" },
            { value: "clone", label: "Clone a template" },
            ...(can(me, "admin") ? [{ value: "image", label: "Node image" }] : []),
          ]} />
          {tab === "proxmox" && <ProxmoxTab info={info} existingNames={existingNames} />}
          {tab === "other" && <OtherTab info={info} existingNames={existingNames} />}
          {tab === "clone" && <CloneTab url={info.controller_url} />}
          {tab === "image" && <ImageTab info={info} />}
        </div>
      )}
    </Dialog>
  );
}

function NoImage({ admin }: { admin: boolean }) {
  return admin ? (
    <div className="space-y-4">
      <Callout tone="blue" title="Upload the node image once">
        Upload <span className="mono">otgen-node.qcow2</span> from the otgen appliance build. Afterwards anyone can create
        nodes from this dialog - for Proxmox with a single command, for other hypervisors as a download.
      </Callout>
      <UploadBox />
    </div>
  ) : (
    <Callout tone="amber" title="No node image on this controller yet">
      Ask an administrator to upload the node image (Nodes - Add node). Until then, clone an existing otgen node template in your hypervisor.
    </Callout>
  );
}

function UploadBox({ replace }: { replace?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [progress, setProgress] = useState<number | null>(null);

  function upload(file: File) {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", `/api/v1/appliance/node-image?filename=${encodeURIComponent(file.name)}`);
    xhr.upload.onprogress = (e) => e.lengthComputable && setProgress(e.loaded / e.total);
    xhr.onload = () => {
      setProgress(null);
      if (xhr.status >= 200 && xhr.status < 300) {
        toast.success("Node image uploaded.");
        queryClient.invalidateQueries({ queryKey: ["appliance"] });
      } else {
        let msg = `Upload failed (${xhr.status})`;
        try { msg = JSON.parse(xhr.responseText).detail ?? msg; } catch { /* not json */ }
        toast.error(msg);
      }
    };
    xhr.onerror = () => { setProgress(null); toast.error("Upload failed - the connection was interrupted."); };
    setProgress(0);
    xhr.send(file);
  }

  return (
    <div className="rounded-xl border border-dashed border-line p-5 text-center">
      <input ref={input} type="file" accept=".qcow2" className="hidden"
        onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(f); e.target.value = ""; }} />
      {progress === null ? (
        <Button variant={replace ? "secondary" : "primary"} onClick={() => input.current?.click()}>
          <Upload className="size-4" />{replace ? "Replace image..." : "Choose otgen-node.qcow2..."}
        </Button>
      ) : (
        <div className="space-y-2">
          <div className="text-sm">Uploading... {Math.round(progress * 100)}%</div>
          <div className="h-2 rounded-full bg-panel-2 overflow-hidden"><div className="h-full bg-brand-500 transition-all" style={{ width: `${progress * 100}%` }} /></div>
          <div className="text-xs text-muted">Keep this dialog open until the upload has finished.</div>
        </div>
      )}
    </div>
  );
}

function ProxmoxTab({ info, existingNames }: { info: ApplianceInfo; existingNames: string[] }) {
  const [form, setForm] = useState<ProxmoxForm>(() => ({
    ...remembered(), name: nextName(existingNames), vmid: "", address: "", gateway: "", dns: "", memory_mb: "2048",
  }));
  const [script, setScript] = useState<string | null>(null);
  const set = (k: keyof ProxmoxForm) => (e: React.ChangeEvent<HTMLInputElement>) => { setForm({ ...form, [k]: e.target.value }); setScript(null); };
  const create = useMutation({
    mutationFn: () => post<{ script: string }>("/appliance/proxmox", { ...form, vmid: Number(form.vmid), memory_mb: Number(form.memory_mb) }),
    onSuccess: (r) => {
      setScript(r.script);
      localStorage.setItem(STORE_KEY, JSON.stringify({ storage: form.storage, mgmt_bridge: form.mgmt_bridge, trunk_bridge: form.trunk_bridge }));
    },
    onError: (e: ApiError) => toast.error(e.message),
  });

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Node name"><Input value={form.name} onChange={set("name")} /></Field>
        <Field label="VM ID" hint="A free VM ID on your Proxmox host."><Input value={form.vmid} onChange={set("vmid")} inputMode="numeric" placeholder="e.g. 1202" /></Field>
        <Field label="Disk storage" hint="Where the node disks are created, e.g. local-lvm."><Input value={form.storage} onChange={set("storage")} /></Field>
        <Field label="Memory (MB)" hint="2048 recommended, 1024 minimum."><Input value={form.memory_mb} onChange={set("memory_mb")} inputMode="numeric" /></Field>
        <Field label="Management bridge" hint="Reaches this controller."><Input value={form.mgmt_bridge} onChange={set("mgmt_bridge")} /></Field>
        <Field label="Test bridge" hint="VLAN-aware bridge without tag - the trunk to the firewall. Optional."><Input value={form.trunk_bridge} onChange={set("trunk_bridge")} placeholder="e.g. vmbr11" /></Field>
        <Field label="Management IP" hint="Leave empty for DHCP."><Input value={form.address} onChange={set("address")} placeholder="e.g. 192.168.10.215/24" /></Field>
        <Field label="Gateway / DNS" hint="Only with a static IP.">
          <div className="flex gap-2">
            <Input value={form.gateway} onChange={set("gateway")} placeholder="Gateway" disabled={!form.address} />
            <Input value={form.dns} onChange={set("dns")} placeholder="DNS" disabled={!form.address} />
          </div>
        </Field>
      </div>
      {!script ? (
        <div className="flex justify-end">
          <Button variant="primary" loading={create.isPending} disabled={!form.vmid || !form.name} onClick={() => create.mutate()}>
            <Terminal className="size-4" />Create command
          </Button>
        </div>
      ) : (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="text-sm"><b>Run this in the Proxmox shell</b> <span className="text-muted">(Datacenter - your host - Shell)</span></div>
            <Button size="sm" variant="primary" onClick={() => { navigator.clipboard.writeText(script); toast.success("Command copied."); }}>
              <Copy className="size-3.5" />Copy
            </Button>
          </div>
          <pre className="mono text-[11.5px] leading-relaxed bg-slate-950 text-slate-100 rounded-lg p-3 overflow-x-auto max-h-72">{script}</pre>
          <div className="text-xs text-muted">
            It downloads the node image ({bytes(info.node_image!.size)}) and its setup data from this controller, creates VM {form.vmid} and
            starts it. The node then appears on this page with a pairing code - compare it with the VM console and click Adopt.
            The download link in the command is valid for two hours.
          </div>
        </div>
      )}
    </div>
  );
}

function OtherTab({ info, existingNames }: { info: ApplianceInfo; existingNames: string[] }) {
  const [name, setName] = useState(() => nextName(existingNames));
  const [mac, setMac] = useState("");
  const [address, setAddress] = useState("");
  const [gateway, setGateway] = useState("");
  const seedUrl = useMemo(() => {
    const q = new URLSearchParams({ name });
    if (mac) q.set("mac", mac);
    if (address) { q.set("address", address); if (gateway) q.set("gateway", gateway); }
    return `/api/v1/appliance/seed.iso?${q}`;
  }, [name, mac, address, gateway]);
  const img = info.node_image!;
  return (
    <div className="space-y-5 text-sm">
      <div>
        <div className="font-medium mb-2">1. Download the node disk</div>
        <div className="flex flex-wrap gap-2">
          <a href="/api/v1/appliance/download/otgen-node.qcow2"><Button><Download className="size-4" />qcow2 - KVM, Proxmox ({bytes(img.size)})</Button></a>
          {info.convert_supported && <a href="/api/v1/appliance/download/otgen-node.vmdk"><Button><Download className="size-4" />VMDK - VMware</Button></a>}
        </div>
        {info.convert_supported && <div className="text-xs text-muted mt-1">The VMDK is prepared on the first download; that can take a minute.</div>}
      </div>
      <div>
        <div className="font-medium mb-2">2. Download the setup ISO for this node</div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Node name"><Input value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <Field label="MAC of the management NIC" hint="Optional. Needed for a static IP."><Input value={mac} onChange={(e) => setMac(e.target.value)} placeholder="e.g. 00:50:56:12:34:56" /></Field>
          <Field label="Management IP" hint="Leave empty for DHCP."><Input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="e.g. 192.168.10.215/24" disabled={!mac} /></Field>
          <Field label="Gateway"><Input value={gateway} onChange={(e) => setGateway(e.target.value)} disabled={!address} /></Field>
        </div>
        {info.seed_supported ? (
          <a href={seedUrl} className="inline-block mt-2"><Button><Download className="size-4" />otgen-seed-{name || "node"}.iso</Button></a>
        ) : <Callout tone="amber">This controller cannot create ISO files. The node still finds the controller via mDNS or its console.</Callout>}
      </div>
      <div>
        <div className="font-medium mb-1">3. Create the VM</div>
        <ul className="list-disc pl-5 text-muted space-y-0.5">
          <li>Linux 64-bit, 2 CPUs, 2 GB RAM; use the downloaded disk as the boot disk</li>
          <li>Attach the setup ISO as CD-ROM - it tells the node the address of this controller ({info.controller_url})</li>
          <li>NIC 1 on the management network, NIC 2 on the test trunk (all VLANs, promiscuous mode / MAC changes allowed)</li>
        </ul>
      </div>
    </div>
  );
}

function CloneTab({ url }: { url: string }) {
  return (
    <ol className="space-y-3 text-sm">
      <li><b>1. Clone</b> your <span className="mono">otgen-node</span> template. NIC 1 on the management bridge, NIC 2 on a VLAN-aware bridge without VLAN tag.</li>
      <li><b>2. Start it.</b> It finds this controller automatically. In another network, enter <span className="mono">{url}</span> on the node console (menu item "c").</li>
      <li><b>3. Adopt it</b> on this page after comparing the pairing code.</li>
    </ol>
  );
}

function ImageTab({ info }: { info: ApplianceInfo }) {
  const img = info.node_image!;
  return (
    <div className="space-y-4 text-sm">
      <div className="grid grid-cols-2 gap-x-6 gap-y-1">
        <div className="text-muted">File</div><div className="mono">{img.original_name}</div>
        <div className="text-muted">Size</div><div>{bytes(img.size)}{img.virtual_size ? ` (disk ${bytes(img.virtual_size)})` : ""}</div>
        <div className="text-muted">Uploaded</div><div>{fmtDate(img.uploaded_at)} by {img.uploaded_by}</div>
        <div className="text-muted">SHA-256</div><div className="mono text-xs break-all">{img.sha256}</div>
        <div className="text-muted">Agent update on first boot</div>
        <div>{info.agent_package ? "Yes - new nodes install this controller's agent version" : "No agent package on this controller - nodes keep the agent from the image"}</div>
      </div>
      <UploadBox replace />
    </div>
  );
}

