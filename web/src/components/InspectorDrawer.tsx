import { useEffect, useState } from "react";
import { Activity, Cpu, Link2, Network, Server, X } from "lucide-react";
import { fetchDeviceDetail } from "../api/client";
import type { Device, DeviceDetailResponse, DeviceStatus } from "../types/topology";

/** Props for the right-hand device details inspector slide-over drawer. */
interface InspectorDrawerProps {
  deviceId: string | null;
  devicesById: Record<string, Device>;
  onClose: () => void;
  onSelectDevice: (id: string) => void;
}

const PORT_SERVICES: Record<number, string> = {
  22: "SSH",
  53: "DNS",
  80: "HTTP",
  161: "SNMP",
  443: "HTTPS",
  445: "SMB",
  554: "RTSP",
  3389: "RDP",
  8080: "HTTP-Alt",
  9100: "JetDirect",
};

const STATUS_BADGE: Record<DeviceStatus, string> = {
  online: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  degraded: "bg-amber-50 text-amber-700 ring-amber-200",
  offline: "bg-rose-50 text-rose-700 ring-rose-200",
};

/** Right-hand drawer displaying device hardware/IP info, open ports, SNMP tables, and topology links. */
export function InspectorDrawer({
  deviceId,
  devicesById,
  onClose,
  onSelectDevice,
}: InspectorDrawerProps) {
  const [detail, setDetail] = useState<DeviceDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!deviceId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchDeviceDetail(deviceId)
      .then((data) => {
        if (!cancelled) setDetail(data);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Error cargando detalles");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [deviceId]);

  if (!deviceId) return null;

  const dev = detail?.device ?? devicesById[deviceId];

  return (
    <aside className="z-30 flex h-full w-full max-w-sm flex-col border-l border-slate-200 bg-white shadow-xl sm:w-96">
      <div className="flex items-start justify-between border-b border-slate-100 px-5 py-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="truncate text-sm font-semibold text-slate-900">
              {dev?.hostname || dev?.sys_name || dev?.ip || deviceId}
            </h2>
            {dev && (
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-medium capitalize ring-1 ${
                  STATUS_BADGE[dev.status] ?? STATUS_BADGE.online
                }`}
              >
                {dev.status}
              </span>
            )}
          </div>
          {dev && <p className="mt-0.5 font-mono text-xs text-slate-500">{dev.ip}</p>}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
          aria-label="Cerrar inspector"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
        {loading && !dev && <p className="text-slate-500">Cargando información del equipo...</p>}
        {error && <p className="rounded-lg bg-rose-50 p-2.5 text-rose-700">{error}</p>}

        {dev && (
          <>
            {/* Summary grid */}
            <section className="grid grid-cols-2 gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3">
              <div>
                <p className="text-[10px] uppercase tracking-wider text-slate-400">MAC</p>
                <p className="mt-0.5 font-mono text-[11px] font-medium text-slate-800">
                  {dev.mac || "N/D"}
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wider text-slate-400">Fabricante</p>
                <p className="mt-0.5 truncate font-medium text-slate-800">
                  {dev.vendor || "Desconocido"}
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wider text-slate-400">Tipo</p>
                <p className="mt-0.5 capitalize font-medium text-slate-800">{dev.device_type}</p>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wider text-slate-400">Latencia</p>
                <p className="mt-0.5 flex items-center gap-1 font-mono font-medium text-slate-800">
                  <Activity className="h-3 w-3 text-slate-400" />
                  {dev.latency_ms > 0 ? `${dev.latency_ms} ms` : "—"}
                </p>
              </div>
            </section>

            {/* Open ports */}
            <section>
              <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <Server className="h-3.5 w-3.5" />
                Puertos abiertos
              </h3>
              {dev.open_ports && dev.open_ports.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {dev.open_ports.map((port) => (
                    <span
                      key={port}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700"
                    >
                      <span>{port}</span>
                      {PORT_SERVICES[port] && (
                        <span className="text-[10px] text-slate-400">{PORT_SERVICES[port]}</span>
                      )}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-slate-400">Sin puertos comunes detectados</p>
              )}
            </section>

            {/* System / HTTP Banner / SNMP Description */}
            {(dev.sys_descr || dev.sys_object_id) && (
              <section>
                <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <Cpu className="h-3.5 w-3.5" />
                  {dev.snmp_enabled ? "Sistema SNMP" : "Servicio / Banner"}
                </h3>
                <div className="space-y-1.5 rounded-xl border border-slate-200 bg-white p-3">
                  {dev.sys_descr && <p className="text-[11px] leading-relaxed text-slate-700">{dev.sys_descr}</p>}
                  {dev.sys_object_id && (
                    <p className="font-mono text-[10px] text-slate-400">OID: {dev.sys_object_id}</p>
                  )}
                </div>
              </section>
            )}

            {/* SNMP Interfaces */}
            {dev.snmp_enabled && dev.interfaces && dev.interfaces.length > 0 && (
              <section>
                <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <Network className="h-3.5 w-3.5" />
                  Interfaces ({dev.interfaces.length})
                </h3>
                <div className="overflow-hidden rounded-xl border border-slate-200">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-slate-50 text-[10px] uppercase text-slate-400">
                      <tr>
                        <th className="px-2.5 py-1.5 font-medium">Puerto</th>
                        <th className="px-2.5 py-1.5 font-medium">Estado</th>
                        <th className="px-2.5 py-1.5 text-right font-medium">Vel.</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {dev.interfaces.map((iface) => (
                        <tr key={iface.index} className="hover:bg-slate-50/70">
                          <td className="px-2.5 py-1.5 font-mono font-medium text-slate-800">{iface.name}</td>
                          <td className="px-2.5 py-1.5">
                            <span
                              className={`inline-flex items-center gap-1 font-medium ${
                                iface.status === "up" ? "text-emerald-600" : "text-slate-400"
                              }`}
                            >
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${
                                  iface.status === "up" ? "bg-emerald-500" : "bg-slate-300"
                                }`}
                              />
                              {iface.status}
                            </span>
                          </td>
                          <td className="px-2.5 py-1.5 text-right font-mono text-slate-500">
                            {iface.speed_mbps >= 1000
                              ? `${iface.speed_mbps / 1000}G`
                              : iface.speed_mbps > 0
                                ? `${iface.speed_mbps}M`
                                : "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {/* L2 Neighbors */}
            {dev.snmp_enabled && dev.neighbors && dev.neighbors.length > 0 && (
              <section>
                <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <Link2 className="h-3.5 w-3.5" />
                  Vecinos LLDP / CDP ({dev.neighbors.length})
                </h3>
                <div className="space-y-1.5">
                  {dev.neighbors.map((n, idx) => (
                    <div
                      key={`${n.local_port}-${idx}`}
                      className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2"
                    >
                      <div className="min-w-0">
                        <p className="truncate font-medium text-slate-800">
                          {n.remote_device || n.remote_ip || n.remote_mac}
                        </p>
                        <p className="font-mono text-[10px] text-slate-500">
                          {n.local_port} ↔ {n.remote_port || "?"}
                        </p>
                      </div>
                      <span className="rounded bg-sky-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sky-700">
                        {n.protocol}
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Topology links */}
            {detail?.links && detail.links.length > 0 && (
              <section>
                <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <Link2 className="h-3.5 w-3.5" />
                  Enlaces en Topología ({detail.links.length})
                </h3>
                <div className="space-y-1.5">
                  {detail.links.map((link) => {
                    const peerId = link.source_id === dev.id ? link.target_id : link.source_id;
                    const peer = devicesById[peerId];
                    const localPort = link.source_id === dev.id ? link.source_port : link.target_port;
                    const peerPort = link.source_id === dev.id ? link.target_port : link.source_port;
                    return (
                      <button
                        key={link.id}
                        type="button"
                        onClick={() => onSelectDevice(peerId)}
                        className="flex w-full items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-left transition-colors hover:bg-slate-50"
                      >
                        <div className="min-w-0">
                          <p className="truncate font-medium text-slate-800">
                            {peer?.hostname || peer?.ip || peerId}
                          </p>
                          {(localPort || peerPort) && (
                            <p className="font-mono text-[10px] text-slate-500">
                              {localPort || "?"} ↔ {peerPort || "?"}
                            </p>
                          )}
                        </div>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                          {link.link_type}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </aside>
  );
}
