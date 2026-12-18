import type {
  Device,
  DeviceDetailResponse,
  SNMPConfig,
  Scan,
  ScanProgressPayload,
  TopologyResponse,
} from "../types/topology";

/** Executes a fetch request and throws a parsed API error message on non-2xx responses. */
async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

/** Fetches the current topology graph (nodes, edges, and metadata) from GET /api/topology. */
export function fetchTopology(): Promise<TopologyResponse> {
  return requestJSON<TopologyResponse>("/api/topology");
}

/** Fetches full device details, SNMP tables, and connected links from GET /api/devices/:id. */
export function fetchDeviceDetail(id: string): Promise<DeviceDetailResponse> {
  return requestJSON<DeviceDetailResponse>(`/api/devices/${encodeURIComponent(id)}`);
}

/** Fetches the latest discovery scan record from GET /api/scans/latest. */
export function fetchLatestScan(): Promise<Scan | null> {
  return requestJSON<Scan | null>("/api/scans/latest");
}

/** Starts an asynchronous discovery scan for the given CIDRs and optional SNMP config via POST /api/scans. */
export function startScan(cidrs: string[], snmp: SNMPConfig): Promise<Scan> {
  return requestJSON<Scan>("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cidrs, snmp }),
  });
}

/** Clears all discovered devices and links from the backend database via DELETE /api/topology. */
export async function clearTopology(): Promise<void> {
  await requestJSON<{ status: string }>("/api/topology", {
    method: "DELETE",
  });
}

/** Callbacks invoked for each Server-Sent Event emitted by GET /api/events. */
export interface SSEHandlers {
  onScanStarted?: (scan: Scan) => void;
  onScanProgress?: (progress: ScanProgressPayload) => void;
  onDeviceDiscovered?: (device: Device) => void;
  onTopologyUpdated?: () => void;
  onScanCompleted?: (scan: Scan) => void;
  onScanFailed?: (scan: Scan) => void;
}

/** Opens an EventSource subscription to /api/events and returns an unsubscribe cleanup function. */
export function subscribeEvents(handlers: SSEHandlers): () => void {
  const es = new EventSource("/api/events");

  const parsePayload = <T>(ev: MessageEvent): T | null => {
    try {
      const parsed = JSON.parse(ev.data) as { payload?: T };
      return parsed.payload ?? null;
    } catch {
      return null;
    }
  };

  es.addEventListener("scan_started", (ev) => {
    const payload = parsePayload<Scan>(ev as MessageEvent);
    if (payload) handlers.onScanStarted?.(payload);
  });

  es.addEventListener("scan_progress", (ev) => {
    const payload = parsePayload<ScanProgressPayload>(ev as MessageEvent);
    if (payload) handlers.onScanProgress?.(payload);
  });

  es.addEventListener("device_discovered", (ev) => {
    const payload = parsePayload<Device>(ev as MessageEvent);
    if (payload) handlers.onDeviceDiscovered?.(payload);
  });

  es.addEventListener("topology_updated", () => {
    handlers.onTopologyUpdated?.();
  });

  es.addEventListener("scan_completed", (ev) => {
    const payload = parsePayload<Scan>(ev as MessageEvent);
    if (payload) handlers.onScanCompleted?.(payload);
  });

  es.addEventListener("scan_failed", (ev) => {
    const payload = parsePayload<Scan>(ev as MessageEvent);
    if (payload) handlers.onScanFailed?.(payload);
  });

  return () => {
    es.close();
  };
}
