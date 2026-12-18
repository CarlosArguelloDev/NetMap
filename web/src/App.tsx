import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { LayoutGrid, Trash2 } from "lucide-react";

import { clearTopology, fetchTopology, startScan, subscribeEvents } from "./api/client";
import { DeviceNode } from "./components/DeviceNode";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { SnmpModal } from "./components/SnmpModal";
import { TopBar } from "./components/TopBar";
import { TopologyEdge } from "./components/TopologyEdge";
import type {
  Device,
  DeviceType,
  SNMPConfig,
  ScanProgressPayload,
  TopologyResponse,
} from "./types/topology";
import { applyDagreLayout, type AppEdge, type AppNode } from "./utils/layout";

const nodeTypes = { device: DeviceNode };
const edgeTypes = { topology: TopologyEdge };

/** Main interactive topology workspace managing React Flow state, SSE events, filters, and inspector drawer. */
function TopologyCanvas() {
  const { fitView } = useReactFlow();

  const [nodes, setNodes, onNodesChange] = useNodesState<AppNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<AppEdge>([]);
  const [rawDevices, setRawDevices] = useState<Device[]>([]);
  const [mockMode, setMockMode] = useState(false);

  const [cidrInput, setCidrInput] = useState("192.168.1.0/24");
  const cidrTouchedRef = useRef(false);
  const [snmpConfig, setSnmpConfig] = useState<SNMPConfig>({
    enabled: true,
    version: "2c",
    port: 161,
    community: "public",
    sec_level: "authPriv",
    auth_protocol: "SHA",
    priv_protocol: "AES",
  });
  const [snmpModalOpen, setSnmpModalOpen] = useState(false);

  const [scanRunning, setScanRunning] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgressPayload | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<DeviceType | "all">("all");
  const [subnetFilter, setSubnetFilter] = useState<string>("all");
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);

  const loadTopology = useCallback(
    async (shouldFit = true) => {
      try {
        const res: TopologyResponse = await fetchTopology();
        const mappedNodes: AppNode[] = res.nodes.map((n) => ({
          id: n.id,
          type: "device",
          position: n.position,
          data: { ...n.data },
        }));
        const mappedEdges: AppEdge[] = res.edges.map((e) => ({
          id: e.id,
          source: e.source,
          target: e.target,
          type: "topology",
          data: e.data,
        }));

        const layouted = applyDagreLayout(mappedNodes, mappedEdges);
        setNodes(layouted.nodes);
        setEdges(layouted.edges);
        setRawDevices(res.nodes.map((n) => n.data));
        setMockMode(res.meta.mock_mode);
        setScanRunning(res.meta.scan_running);
        if (!cidrTouchedRef.current && res.meta.suggested_cidrs && res.meta.suggested_cidrs.length > 0) {
          setCidrInput(res.meta.suggested_cidrs.join(", "));
        }

        if (shouldFit && layouted.nodes.length > 0) {
          setTimeout(() => {
            void fitView({ padding: 0.14, duration: 250 });
          }, 60);
        }
      } catch (err: unknown) {
        setErrorBanner(err instanceof Error ? err.message : "No se pudo cargar la topología");
      }
    },
    [fitView, setEdges, setNodes]
  );

  useEffect(() => {
    void loadTopology(true);
  }, [loadTopology]);

  // Real-time SSE updates
  useEffect(() => {
    const unsubscribe = subscribeEvents({
      onScanStarted: (scan) => {
        setScanRunning(true);
        setErrorBanner(null);
        setStatusBanner(null);
        setScanProgress({
          scan_id: scan.id,
          scanned_hosts: 0,
          total_hosts: scan.total_hosts || 254,
          alive_hosts: 0,
        });
      },
      onScanProgress: (progress) => {
        setScanRunning(true);
        setScanProgress(progress);
      },
      onDeviceDiscovered: () => {
        void loadTopology(false);
      },
      onTopologyUpdated: () => {
        void loadTopology(true);
      },
      onScanCompleted: (scan) => {
        setScanRunning(false);
        setScanProgress(null);
        setStatusBanner(
          `Escaneo completado (${scan.cidrs.join(", ")}): ${scan.discovered_count} equipos respondieron en el rango.`
        );
        void loadTopology(true);
      },
      onScanFailed: (scan) => {
        setScanRunning(false);
        setScanProgress(null);
        setErrorBanner(scan.error_message || "El escaneo falló");
      },
    });
    return unsubscribe;
  }, [loadTopology]);

  const subnetOptions = useMemo(() => {
    const set = new Set<string>();
    for (const d of rawDevices) {
      const parts = d.ip.split(".");
      if (parts.length === 4) {
        set.add(`${parts[0]}.${parts[1]}.${parts[2]}.0/24`);
      }
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  }, [rawDevices]);

  // Apply search, type, and subnet/VLAN filter dimming non-matching nodes cleanly without losing graph context
  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return nodes.map((node) => {
      const d = node.data;
      const parts = d.ip.split(".");
      const nodeSubnet = parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : "";
      const matchesSubnet = subnetFilter === "all" || nodeSubnet === subnetFilter;
      const matchesType = typeFilter === "all" || d.device_type === typeFilter;
      const matchesQuery =
        q === "" ||
        d.ip.toLowerCase().includes(q) ||
        d.mac.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q);
      return {
        ...node,
        data: {
          ...d,
          dimmed: !(matchesSubnet && matchesType && matchesQuery),
        },
      };
    });
  }, [nodes, searchQuery, subnetFilter, typeFilter]);

  const devicesById = useMemo(() => {
    const map: Record<string, Device> = {};
    for (const d of rawDevices) {
      map[d.id] = d;
    }
    return map;
  }, [rawDevices]);

  const handleStartScan = async () => {
    const cidrs = cidrInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (cidrs.length === 0) {
      setErrorBanner("Ingresa al menos un rango CIDR válido (ej. 192.168.1.0/24)");
      return;
    }
    setErrorBanner(null);
    setScanRunning(true);
    try {
      await startScan(cidrs, snmpConfig);
    } catch (err: unknown) {
      setScanRunning(false);
      setErrorBanner(err instanceof Error ? err.message : "Error al iniciar escaneo");
    }
  };

  const handleAutoLayout = () => {
    const layouted = applyDagreLayout(nodes, edges);
    setNodes(layouted.nodes);
    setEdges(layouted.edges);
    setTimeout(() => {
      void fitView({ padding: 0.14, duration: 300 });
    }, 60);
  };

  const handleClearTopology = async () => {
    if (scanRunning) return;
    if (!window.confirm("¿Vaciar todos los dispositivos y enlaces descubiertos del mapa?")) {
      return;
    }
    try {
      setErrorBanner(null);
      setStatusBanner(null);
      setSelectedDeviceId(null);
      await clearTopology();
      await loadTopology(true);
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : "No se pudo limpiar la topología");
    }
  };

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-slate-50">
      <TopBar
        cidrInput={cidrInput}
        onCidrChange={(val) => {
          cidrTouchedRef.current = true;
          setCidrInput(val);
        }}
        onStartScan={handleStartScan}
        scanRunning={scanRunning}
        scanProgress={scanProgress}
        snmpConfig={snmpConfig}
        onOpenSnmp={() => setSnmpModalOpen(true)}
        searchQuery={searchQuery}
        onSearchChange={setSearchQuery}
        typeFilter={typeFilter}
        onTypeFilterChange={setTypeFilter}
        subnetFilter={subnetFilter}
        subnetOptions={subnetOptions}
        onSubnetFilterChange={setSubnetFilter}
        mockMode={mockMode}
      />

      {statusBanner && (
        <div className="flex items-center justify-between border-b border-emerald-200 bg-emerald-50 px-4 py-1.5 text-xs text-emerald-800">
          <span>{statusBanner}</span>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="font-medium underline hover:text-emerald-950"
          >
            Ocultar
          </button>
        </div>
      )}

      {errorBanner && (
        <div className="flex items-center justify-between border-b border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-700">
          <span>{errorBanner}</span>
          <button
            type="button"
            onClick={() => setErrorBanner(null)}
            className="font-medium underline hover:text-rose-900"
          >
            Cerrar
          </button>
        </div>
      )}

      <div className="relative flex flex-1 overflow-hidden">
        <div className="relative flex-1">
          <ReactFlow
            nodes={filteredNodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={(_ev, node) => setSelectedDeviceId(node.id)}
            onPaneClick={() => setSelectedDeviceId(null)}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            fitView
            minZoom={0.08}
            maxZoom={1.8}
            proOptions={{ hideAttribution: true }}
          >
            <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} color="#cbd5e1" />
            <Controls position="bottom-left" />
            <MiniMap
              position="bottom-right"
              nodeColor={(n) => {
                const status = (n.data as { status?: string } | undefined)?.status;
                if (status === "degraded") return "#f59e0b";
                if (status === "offline") return "#f43f5e";
                return "#10b981";
              }}
              maskColor="rgba(248, 250, 252, 0.75)"
            />
          </ReactFlow>

          {/* Top-left floating stats & auto-layout button */}
          <div className="pointer-events-none absolute left-4 top-4 z-10 flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleAutoLayout}
              className="pointer-events-auto inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white/95 px-3 py-1.5 text-xs font-medium text-slate-700 shadow-xs backdrop-blur-xs transition-colors hover:bg-slate-50"
            >
              <LayoutGrid className="h-3.5 w-3.5 text-slate-500" />
              <span>Auto-layout</span>
            </button>

            {rawDevices.length > 0 && (
              <button
                type="button"
                onClick={handleClearTopology}
                disabled={scanRunning}
                className="pointer-events-auto inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white/95 px-3 py-1.5 text-xs font-medium text-slate-600 shadow-xs backdrop-blur-xs transition-colors hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700 disabled:opacity-50"
                title="Limpiar nodos y enlaces del mapa"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Limpiar</span>
              </button>
            )}

            <div className="pointer-events-auto flex items-center gap-3 rounded-lg border border-slate-200 bg-white/95 px-3 py-1.5 text-[11px] text-slate-600 shadow-xs backdrop-blur-xs">
              <span>
                <strong className="font-semibold text-slate-900">{rawDevices.length}</strong> equipos
              </span>
              <span className="h-3 w-px bg-slate-200" />
              <span>
                <strong className="font-semibold text-slate-900">{edges.length}</strong> enlaces
              </span>
              <span className="hidden h-3 w-px bg-slate-200 sm:inline-block" />
              <span className="hidden items-center gap-1.5 sm:inline-flex">
                <span className="h-0.5 w-3 bg-sky-600" /> LLDP/CDP
                <span className="ml-1.5 h-0.5 w-3 bg-slate-500" /> MAC
                <span className="ml-1.5 h-0.5 w-3 border-t border-dashed border-slate-400" /> L3
              </span>
            </div>
          </div>

          {rawDevices.length === 0 && !scanRunning && (
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
              <div className="rounded-2xl border border-slate-200 bg-white/90 px-6 py-5 text-center shadow-sm">
                <p className="text-sm font-medium text-slate-800">Sin dispositivos descubiertos</p>
                <p className="mt-1 text-xs text-slate-500">
                  Ingresa un rango CIDR arriba y haz clic en <strong>Escanear</strong> para mapear la red.
                </p>
              </div>
            </div>
          )}
        </div>

        <InspectorDrawer
          deviceId={selectedDeviceId}
          devicesById={devicesById}
          onClose={() => setSelectedDeviceId(null)}
          onSelectDevice={(id) => setSelectedDeviceId(id)}
        />
      </div>

      <SnmpModal
        open={snmpModalOpen}
        config={snmpConfig}
        onClose={() => setSnmpModalOpen(false)}
        onSave={setSnmpConfig}
      />
    </div>
  );
}

/** Root NetMap application wrapped in ReactFlowProvider. */
export default function App() {
  return (
    <ReactFlowProvider>
      <TopologyCanvas />
    </ReactFlowProvider>
  );
}
