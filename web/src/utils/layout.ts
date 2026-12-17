import dagre from "@dagrejs/dagre";
import type { Edge, Node } from "@xyflow/react";
import type { Device, LinkData } from "../types/topology";

export interface DeviceNodeData extends Device {
  dimmed?: boolean;
  [key: string]: unknown;
}

export type AppNode = Node<DeviceNodeData, "device">;
export type AppEdge = Edge<LinkData, "topology">;

const NODE_WIDTH = 228;
const NODE_HEIGHT = 82;

const RANK_PRIORITY: Record<string, number> = {
  router: 0,
  switch: 1,
  server: 2,
  printer: 3,
  camera: 3,
  workstation: 3,
  unknown: 3,
};

export function applyDagreLayout(nodes: AppNode[], edges: AppEdge[]): { nodes: AppNode[]; edges: AppEdge[] } {
  if (nodes.length === 0) {
    return { nodes, edges };
  }

  const g = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
  g.setGraph({
    rankdir: "TB",
    nodesep: 52,
    ranksep: 96,
    marginx: 32,
    marginy: 32,
  });

  // Sort nodes so routers and switches are registered first for stable hierarchical ordering.
  const ordered = [...nodes].sort((a, b) => {
    const ra = RANK_PRIORITY[a.data.device_type] ?? 3;
    const rb = RANK_PRIORITY[b.data.device_type] ?? 3;
    if (ra !== rb) return ra - rb;
    return a.data.ip.localeCompare(b.data.ip, undefined, { numeric: true });
  });

  for (const node of ordered) {
    g.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  }

  for (const edge of edges) {
    if (g.hasNode(edge.source) && g.hasNode(edge.target)) {
      g.setEdge(edge.source, edge.target);
    }
  }

  dagre.layout(g);

  const layoutedNodes = nodes.map((node) => {
    const pos = g.node(node.id);
    if (!pos) return node;
    return {
      ...node,
      position: {
        x: pos.x - NODE_WIDTH / 2,
        y: pos.y - NODE_HEIGHT / 2,
      },
    };
  });

  return { nodes: layoutedNodes, edges };
}
