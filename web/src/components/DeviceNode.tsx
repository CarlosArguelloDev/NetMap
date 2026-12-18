import { Handle, Position, type NodeProps } from "@xyflow/react";
import {
  Camera,
  HelpCircle,
  Laptop,
  Network,
  Printer,
  Router,
  Server,
} from "lucide-react";
import type { AppNode } from "../utils/layout";
import type { DeviceStatus, DeviceType } from "../types/topology";

/** Renders a Lucide icon matching the inferred device category. */
function DeviceIcon({ type }: { type: DeviceType }) {
  const cls = "h-4 w-4";
  switch (type) {
    case "router":
      return <Router className={cls} />;
    case "switch":
      return <Network className={cls} />;
    case "server":
      return <Server className={cls} />;
    case "workstation":
      return <Laptop className={cls} />;
    case "printer":
      return <Printer className={cls} />;
    case "camera":
      return <Camera className={cls} />;
    default:
      return <HelpCircle className={cls} />;
  }
}

const STATUS_DOT: Record<DeviceStatus, string> = {
  online: "bg-emerald-500 ring-emerald-100",
  degraded: "bg-amber-500 ring-amber-100",
  offline: "bg-rose-500 ring-rose-100",
};

const ICON_BOX: Record<DeviceType, string> = {
  router: "bg-indigo-50 text-indigo-600 border-indigo-100",
  switch: "bg-sky-50 text-sky-600 border-sky-100",
  server: "bg-slate-100 text-slate-700 border-slate-200",
  workstation: "bg-emerald-50 text-emerald-700 border-emerald-100",
  printer: "bg-amber-50 text-amber-700 border-amber-100",
  camera: "bg-violet-50 text-violet-700 border-violet-100",
  unknown: "bg-slate-50 text-slate-500 border-slate-200",
};

/** Custom React Flow node card displaying device icon, hostname/IP, status dot, vendor, and latency. */
export function DeviceNode({ data, selected }: NodeProps<AppNode>) {
  const title = data.hostname || data.sys_name || data.ip;
  const dotClass = STATUS_DOT[data.status] ?? STATUS_DOT.online;
  const iconBox = ICON_BOX[data.device_type] ?? ICON_BOX.unknown;
  const octets = data.ip.split(".");
  const subnetHint = octets.length === 4 ? `.${octets[2]}.0/24` : "";
  const subtitle = data.vendor || (subnetHint ? `${data.device_type} · ${subnetHint}` : data.device_type);

  return (
    <div
      className={`group relative w-[228px] rounded-xl border bg-white px-3 py-2.5 transition-all ${
        selected
          ? "border-slate-900 shadow-md ring-2 ring-slate-900/10"
          : "border-slate-200 shadow-xs hover:border-slate-300 hover:shadow-sm"
      } ${data.dimmed ? "opacity-30" : "opacity-100"}`}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-2 !w-2 !border-white !bg-slate-300"
      />

      <div className="flex items-start gap-2.5">
        <div className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${iconBox}`}>
          <DeviceIcon type={data.device_type} />
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-1.5">
            <span className="truncate text-xs font-semibold text-slate-900" title={title}>
              {title}
            </span>
            <span
              className={`h-2 w-2 shrink-0 rounded-full ring-3 ${dotClass}`}
              title={`Estado: ${data.status}`}
            />
          </div>

          <div className="mt-0.5 flex items-center justify-between gap-1">
            <span className="font-mono text-[11px] text-slate-500">{data.ip}</span>
            {data.snmp_enabled && (
              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-slate-600">
                SNMP
              </span>
            )}
          </div>

          <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
            <span className="truncate">{subtitle}</span>
            {data.latency_ms > 0 && <span className="shrink-0 font-mono">{data.latency_ms}ms</span>}
          </div>
        </div>
      </div>

      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-2 !w-2 !border-white !bg-slate-300"
      />
    </div>
  );
}
