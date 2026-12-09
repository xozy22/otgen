export type Role = "viewer" | "operator" | "engineer" | "admin";

export interface Me { id: string; username: string; role: Role }

export interface InterfaceInfo {
  name: string; mac?: string; ipv4: string[]; is_up: boolean; speed_mbps?: number; mtu?: number; is_management: boolean;
}

export interface VlanObservation {
  vlan_id: number | null; hosts: Record<string, string>; arp_targets: Record<string, number>;
  dhcp_server?: string | null; frames: number;
}

export interface NodeT {
  id: string; name: string; hostname: string; status: "pending" | "adopted" | "rejected"; online: boolean;
  connected: boolean; pairing_code: string; mgmt_ip?: string; agent_version: string;
  capabilities: { os?: string; arch?: string; runtime?: string; raw_sockets?: boolean; tcpdump?: boolean;
    cpu_count?: number; memory_mb?: number; protocols?: string[] };
  interfaces: InterfaceInfo[]; interface_roles: Record<string, "test" | "management" | "unused">;
  labels: Record<string, string>;
  discovery: { at?: string; results?: { interface: string; duration_s: number; error?: string;
    lldp: { chassis_id?: string; port_id?: string; system_name?: string; port_description?: string }[];
    vlans: VlanObservation[] }[] };
  stats: { cpu_percent?: number; memory_percent?: number; endpoints?: number; active_runs?: string[] };
  log_level: string; last_seen?: string; adopted_at?: string; created_at: string;
  attachments?: { id: string; segment_id: string; interface: string; mode: string }[];
}

export interface Zone { id: string; name: string; color: string; description: string; security_level?: number | null }

export interface Segment {
  id: string; name: string; zone_id?: string | null; vlan_id?: number | null; cidr: string; gateway?: string | null;
  pool_start?: string | null; pool_end?: string | null; description: string;
  attachments: { id: string; node_id: string; interface: string; mode: string }[];
}

export interface Suggestion {
  vlan_id: number | null; cidr: string; gateway?: string | null; gateway_reason: string; gateway_vendor?: string | null;
  hosts_seen: number; name: string; existing_segment_id?: string | null;
  attach: { node_id: string; node_name: string; interface: string }[];
}

export interface OperationSpecT {
  name: string; category: string; description: string; params_schema: { properties?: Record<string, JsonProp> };
  dangerous: boolean;
}
export interface JsonProp {
  type?: string; title?: string; default?: unknown; enum?: string[]; minimum?: number; maximum?: number;
  items?: { type: string };
}
export interface PresetT { key: string; name: string; description: string; pattern: TrafficPattern }
export interface ProtocolT {
  name: string; display_name: string; description: string; default_port?: number | null; transport: string;
  roles: string[]; requires_raw: boolean; server_params_schema: { properties?: Record<string, JsonProp> };
  operations: OperationSpecT[]; presets: PresetT[];
}

export interface GeneratorSpec {
  type: string; value?: number; min?: number; max?: number; period_s?: number; step?: number; stddev?: number;
  sequence?: number[]; dwell_s?: number;
}
export interface TagSpec {
  name: string; type: string; unit?: string; generator: GeneratorSpec; addresses: Record<string, string>; writable?: boolean;
}
export interface RoleSpec { protocol: string; role: string; params: Record<string, unknown> }
export interface DeviceSpec {
  id: string; name: string; profile?: string | null; segment_id?: string | null; ip?: string | null; mac?: string | null;
  node_id?: string | null; external?: boolean; roles: RoleSpec[]; tags: TagSpec[]; position: { x: number; y: number };
  notes?: string;
}
export interface OperationStep { op: string; params: Record<string, unknown>; weight?: number }
export interface TrafficPattern {
  type: "cyclic" | "poisson" | "burst" | "once"; interval_ms: number; jitter_ms: number; rate_per_min: number;
  burst_size: number; order: "sequence" | "random"; operations: OperationStep[]; reconnect_each: boolean;
  timeout_ms: number; start_delay_ms: number;
}
export interface Assertion { metric: string; op: string; value: number }
export interface EvidenceAssertion { source: string; log_type?: string | null; field: string; op: string; value?: string | number | null }
export interface Expectation {
  outcome: string; per_category: Record<string, string>; assertions: Assertion[]; evidence: EvidenceAssertion[];
  nat_expected?: boolean;
}
export interface ConnectionSpec {
  id: string; name: string; source: string; target: string; protocol: string; preset?: string | null;
  pattern: TrafficPattern; expect?: Expectation | null; enabled: boolean; target_port?: number | null;
  target_address_override?: string | null;
}
export interface PhaseSpec { name: string; duration_s: number; connections: string[] | null }
export interface ScenarioSpec {
  seed?: number | null; duration_s?: number | null; warmup_s: number; devices: DeviceSpec[];
  connections: ConnectionSpec[]; phases: PhaseSpec[];
}
export interface Scenario {
  id: string; name: string; description: string; version: number; created_at: string; updated_at: string;
  devices: number; connections: number; spec?: ScenarioSpec;
}
export interface Profile {
  id: string; name: string; vendor: string; category: string; icon: string; description: string;
  spec: { roles: RoleSpec[]; tags: TagSpec[] }; builtin: boolean; available: boolean;
}
export interface Issue { level: "error" | "warning" | "info"; message: string; device_id?: string; connection_id?: string;
  fix?: Record<string, string> }

export interface FlowVerdict {
  flow_id: string; name: string; source: string; target: string; source_ip: string; target_ip: string; protocol: string; protocol_name?: string;
  explanation?: string; recommendation?: string; firewall?: string[]; source_zone: string; target_zone: string; expected?: string | null; actual: string; status: string;
  categories: Record<string, { client_ok: number; client_failed: number; server_seen: number; actual: string;
    expected?: string; status?: string; ops: string[] }>;
  metrics: { sent: number; ok: number; failed: number; success_rate?: number | null; latency_avg_ms?: number | null;
    latency_p95_ms?: number | null; latency_max_ms?: number | null; errors: Record<string, number>;
    last_error?: string | null; server_seen: number };
  assertions: { metric?: string; op?: string; value?: number; actual?: number; passed: boolean; message?: string;
    evidence?: EvidenceAssertion }[];
  notes: string[]; evidence: { count?: number; top?: [string, number][]; items?: { log_type: string; action?: string; app?: string; attack?: string; count: number }[] };
}
export interface MatrixCell {
  source_zone: string; target_zone: string; protocol: string; category: string; flows: number; expected: string[];
  actual: string[]; status: string;
}
export interface Run {
  id: string; scenario_id?: string | null; name: string; status: string; created_by: string; created_at: string;
  started_at?: string | null; ended_at?: string | null; error?: string | null; seed: number;
  summary: { issues?: Issue[]; duration_s?: number | null; totals?: { flows: number; sent: number; ok: number;
    failed: number; success_rate?: number | null; server_requests: number }; result?: string;
    verdict_counts?: Record<string, number>; stop_reason?: string; deploy_warnings?: Record<string, string> };
  verdicts: { flows?: FlowVerdict[]; matrix?: MatrixCell[]; counts?: Record<string, number> };
  placement?: Record<string, { node_id?: string; node_name?: string; ip: string; mac?: string; interface?: string;
    vlan_id?: number; segment_id?: string; external?: boolean; mode?: string }>;
  spec?: ScenarioSpec; schedule_id?: string | null;
}
export interface LogEntryT {
  id: number; ts: string; run_id?: string | null; node_id?: string | null; level: string; event: string; message: string;
  fields: Record<string, string>;
}
export interface FlowMetricsEvent {
  flow_id: string; ts: number; sent: number; ok: number; failed: number; errors?: Record<string, number>;
  lat_avg_ms?: number; lat_p95_ms?: number; last_error?: string;
}
export interface CaptureT {
  id: string; run_id?: string | null; node_id: string; device_id?: string | null; device_name: string;
  interface?: string | null; bpf_filter: string; duration_s: number; status: string; detail?: string | null;
  size_bytes: number; summary: { packets?: number; duration_s?: number; protocols?: [string, number][];
    conversations?: { a: string; b: string; protocol: string; packets: number }[]; error?: string };
  reason: string; created_at: string;
}
