import {
  BaseEdge,
  EdgeLabelRenderer,
  getSmoothStepPath,
  type EdgeProps,
} from "@xyflow/react";
import type { AppEdge } from "../utils/layout";

/** Custom smooth-step React Flow edge rendering L2/L3 link styling and LLDP/MAC port badges. */
export function TopologyEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
}: EdgeProps<AppEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 12,
  });

  const linkType = data?.link_type ?? "l3_inferred";
  const isLLDP = linkType === "l2_lldp";
  const isMAC = linkType === "l2_mac";

  let label = "";
  if (data?.source_port && data?.target_port && isLLDP) {
    label = `${data.source_port} ↔ ${data.target_port}`;
  } else if (data?.source_port && isMAC) {
    label = data.source_port;
  }

  const strokeColor = selected
    ? "#0f172a"
    : isLLDP
      ? "#0284c7"
      : isMAC
        ? "#64748b"
        : "#cbd5e1";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          stroke: strokeColor,
          strokeWidth: isLLDP ? 2 : 1.5,
          strokeDasharray: linkType === "l3_inferred" ? "5 4" : undefined,
        }}
      />
      {label && (
        <EdgeLabelRenderer>
          <div
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
            }}
            className={`pointer-events-none nodrag nopan absolute rounded-md border px-1.5 py-0.5 font-mono text-[10px] shadow-2xs ${
              isLLDP
                ? "border-sky-200 bg-sky-50/95 text-sky-700"
                : "border-slate-200 bg-white/95 text-slate-600"
            }`}
          >
            {label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
