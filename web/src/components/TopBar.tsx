import { Filter, Layers, Play, Radar, Search, Settings2 } from "lucide-react";
import type { DeviceType, SNMPConfig, ScanProgressPayload } from "../types/topology";

/** Props for the top navigation, scan trigger, search, and filter toolbar. */
interface TopBarProps {
  cidrInput: string;
  onCidrChange: (val: string) => void;
  onStartScan: () => void;
  scanRunning: boolean;
  scanProgress: ScanProgressPayload | null;
  snmpConfig: SNMPConfig;
  onOpenSnmp: () => void;
  searchQuery: string;
  onSearchChange: (val: string) => void;
  typeFilter: DeviceType | "all";
  onTypeFilterChange: (val: DeviceType | "all") => void;
  subnetFilter: string;
  subnetOptions: string[];
  onSubnetFilterChange: (val: string) => void;
  mockMode: boolean;
}

const DEVICE_TYPE_OPTIONS: { value: DeviceType | "all"; label: string }[] = [
  { value: "all", label: "Todos los tipos" },
  { value: "router", label: "Routers" },
  { value: "switch", label: "Switches" },
  { value: "server", label: "Servidores" },
  { value: "workstation", label: "Workstations" },
  { value: "printer", label: "Impresoras" },
  { value: "camera", label: "Cámaras" },
  { value: "unknown", label: "Otros" },
];

/** Top toolbar providing CIDR scan input, SNMP config trigger, search box, and type/VLAN filters. */
export function TopBar({
  cidrInput,
  onCidrChange,
  onStartScan,
  scanRunning,
  scanProgress,
  snmpConfig,
  onOpenSnmp,
  searchQuery,
  onSearchChange,
  typeFilter,
  onTypeFilterChange,
  subnetFilter,
  subnetOptions,
  onSubnetFilterChange,
  mockMode,
}: TopBarProps) {
  const pct =
    scanProgress && scanProgress.total_hosts > 0
      ? Math.min(100, Math.round((scanProgress.scanned_hosts / scanProgress.total_hosts) * 100))
      : 0;

  return (
    <header className="z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white/95 px-4 py-2.5 backdrop-blur-sm">
      {/* Brand + CIDR + Scan trigger */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 pr-1">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white shadow-xs">
            <Radar className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-semibold tracking-tight text-slate-900">NetMap</span>
              {mockMode && (
                <span className="rounded-full bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 ring-1 ring-amber-200">
                  MOCK
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-500">L2/L3 Topology Mapper</p>
          </div>
        </div>

        <div className="h-6 w-px bg-slate-200 hidden sm:block" />

        <form
          className="flex items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            onStartScan();
          }}
        >
          <input
            type="text"
            value={cidrInput}
            onChange={(e) => onCidrChange(e.target.value)}
            placeholder="192.168.1.0/24"
            aria-label="Rango CIDR"
            className="w-44 sm:w-52 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-800 placeholder:text-slate-400 focus:border-slate-400 focus:bg-white focus:outline-none"
          />

          <button
            type="button"
            onClick={onOpenSnmp}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
              snmpConfig.enabled
                ? "border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
            }`}
            title="Configurar credenciales SNMP opcionales"
          >
            <Settings2 className="h-3.5 w-3.5" />
            <span>SNMP</span>
            {snmpConfig.enabled && (
              <span className="rounded bg-emerald-600 px-1 py-0.2 text-[10px] font-semibold text-white">
                v{snmpConfig.version}
              </span>
            )}
          </button>

          <button
            type="submit"
            disabled={scanRunning}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white shadow-xs transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-400"
          >
            <Play className={`h-3.5 w-3.5 ${scanRunning ? "animate-pulse" : ""}`} />
            <span>{scanRunning ? `Escaneando ${pct}%` : "Escanear"}</span>
          </button>
        </form>
      </div>

      {/* Search + Type Filter */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Buscar IP, MAC, nombre..."
            className="w-48 sm:w-56 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-800 placeholder:text-slate-400 focus:border-slate-400 focus:bg-white focus:outline-none"
          />
        </div>

        <div className="relative flex items-center">
          <Filter className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-400" />
          <select
            value={typeFilter}
            onChange={(e) => onTypeFilterChange(e.target.value as DeviceType | "all")}
            aria-label="Filtrar por tipo de dispositivo"
            className="rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-7 text-xs font-medium text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            {DEVICE_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        {subnetOptions.length > 0 && (
          <div className="relative flex items-center">
            <Layers className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-400" />
            <select
              value={subnetFilter}
              onChange={(e) => onSubnetFilterChange(e.target.value)}
              aria-label="Filtrar por subred o VLAN"
              className="rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-7 font-mono text-xs font-medium text-slate-700 focus:border-slate-400 focus:outline-none"
            >
              <option value="all">Todas las VLANs</option>
              {subnetOptions.map((sn) => (
                <option key={sn} value={sn}>
                  {sn}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
    </header>
  );
}
