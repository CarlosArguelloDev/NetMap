/** Inferred category of a discovered network device. */
export type DeviceType =
  | "router"
  | "switch"
  | "server"
  | "workstation"
  | "printer"
  | "camera"
  | "unknown";

/** Reachability health state reported for a device. */
export type DeviceStatus = "online" | "degraded" | "offline";

/** Method used to discover or infer a topology link between two devices. */
export type LinkType = "l2_lldp" | "l2_mac" | "l3_inferred";

/** Network interface entry retrieved via SNMP IF-MIB. */
export interface InterfaceInfo {
  index: number;
  name: string;
  status: string;
  speed_mbps: number;
}

/** Layer-2 neighbor discovered via LLDP-MIB or CISCO-CDP-MIB. */
export interface NeighborInfo {
  local_port: string;
  remote_device: string;
  remote_port: string;
  remote_ip?: string;
  remote_mac?: string;
  protocol: string;
}

/** Complete device record stored in SQLite and displayed on the topology canvas and inspector. */
export interface Device {
  id: string;
  ip: string;
  mac: string;
  vendor: string;
  hostname: string;
  device_type: DeviceType;
  status: DeviceStatus;
  open_ports: number[];
  latency_ms: number;
  snmp_enabled: boolean;
  sys_name?: string;
  sys_descr?: string;
  sys_object_id?: string;
  interfaces: InterfaceInfo[];
  neighbors: NeighborInfo[];
  last_seen: string;
}

/** Persisted topology link connecting two device IDs. */
export interface Link {
  id: string;
  source_id: string;
  target_id: string;
  source_port: string;
  target_port: string;
  link_type: LinkType;
}

/** Edge metadata carried on React Flow topology edges for port label rendering. */
export interface LinkData {
  source_port: string;
  target_port: string;
  link_type: LinkType;
  [key: string]: unknown;
}

/** React Flow node DTO returned by GET /api/topology. */
export interface TopologyNodeDTO {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: Device;
}

/** React Flow edge DTO returned by GET /api/topology. */
export interface TopologyEdgeDTO {
  id: string;
  source: string;
  target: string;
  type: string;
  data: LinkData;
}

/** Summary metadata returned alongside topology nodes and edges. */
export interface TopologyMeta {
  mock_mode: boolean;
  device_count: number;
  link_count: number;
  scan_running: boolean;
  suggested_cidrs?: string[];
}

/** Payload returned by GET /api/topology. */
export interface TopologyResponse {
  nodes: TopologyNodeDTO[];
  edges: TopologyEdgeDTO[];
  meta: TopologyMeta;
}

/** Payload returned by GET /api/devices/:id. */
export interface DeviceDetailResponse {
  device: Device;
  links: Link[];
}

/** Optional SNMPv2c/v3 credentials sent when starting a discovery scan. */
export interface SNMPConfig {
  enabled: boolean;
  version: "2c" | "3";
  port: number;
  community?: string;
  username?: string;
  sec_level?: "noAuthNoPriv" | "authNoPriv" | "authPriv";
  auth_protocol?: "MD5" | "SHA" | "SHA256";
  auth_passphrase?: string;
  priv_protocol?: "DES" | "AES" | "AES256";
  priv_passphrase?: string;
}

/** Discovery scan job metadata returned by /api/scans endpoints. */
export interface Scan {
  id: string;
  cidrs: string[];
  status: string;
  snmp_enabled: boolean;
  total_hosts: number;
  scanned_hosts: number;
  discovered_count: number;
  error_message?: string;
  started_at: string;
  finished_at?: string;
}

/** Live scan progress payload delivered over SSE scan_progress events. */
export interface ScanProgressPayload {
  scan_id: string;
  scanned_hosts: number;
  total_hosts: number;
  alive_hosts: number;
}
