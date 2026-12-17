export type DeviceType =
  | "router"
  | "switch"
  | "server"
  | "workstation"
  | "printer"
  | "camera"
  | "unknown";

export type DeviceStatus = "online" | "degraded" | "offline";

export type LinkType = "l2_lldp" | "l2_mac" | "l3_inferred";

export interface InterfaceInfo {
  index: number;
  name: string;
  status: string;
  speed_mbps: number;
}

export interface NeighborInfo {
  local_port: string;
  remote_device: string;
  remote_port: string;
  remote_ip?: string;
  remote_mac?: string;
  protocol: string;
}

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

export interface Link {
  id: string;
  source_id: string;
  target_id: string;
  source_port: string;
  target_port: string;
  link_type: LinkType;
}

export interface LinkData {
  source_port: string;
  target_port: string;
  link_type: LinkType;
  [key: string]: unknown;
}

export interface TopologyNodeDTO {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: Device;
}

export interface TopologyEdgeDTO {
  id: string;
  source: string;
  target: string;
  type: string;
  data: LinkData;
}

export interface TopologyMeta {
  mock_mode: boolean;
  device_count: number;
  link_count: number;
  scan_running: boolean;
  suggested_cidrs?: string[];
}

export interface TopologyResponse {
  nodes: TopologyNodeDTO[];
  edges: TopologyEdgeDTO[];
  meta: TopologyMeta;
}

export interface DeviceDetailResponse {
  device: Device;
  links: Link[];
}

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

export interface ScanProgressPayload {
  scan_id: string;
  scanned_hosts: number;
  total_hosts: number;
  alive_hosts: number;
}
