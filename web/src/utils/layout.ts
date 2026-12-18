import dagre from "@dagrejs/dagre";
import type { Edge, Node } from "@xyflow/react";
import type { Device, LinkData } from "../types/topology";

/** Device payload extended with UI-only filter dimming state. */
export interface DeviceNodeData extends Device {
  dimmed?: boolean;
  [key: string]: unknown;
}

/** Typed React Flow node representing a discovered network device. */
export type AppNode = Node<DeviceNodeData, "device">;
/** Typed React Flow edge representing an L2 or L3 topology link. */
export type AppEdge = Edge<LinkData, "topology">;

const NODE_WIDTH = 228;
const NODE_HEIGHT = 82;
const LEAF_THRESHOLD = 4;

const RANK_PRIORITY: Record<string, number> = {
  router: 0,
  switch: 1,
  server: 2,
  printer: 3,
  camera: 3,
  workstation: 3,
  unknown: 3,
};

/** Orders nodes deterministically by infrastructure tier first and numeric IPv4 address second. */
function compareNodes(a: AppNode, b: AppNode): number {
  const ra = RANK_PRIORITY[a.data.device_type] ?? 3;
  const rb = RANK_PRIORITY[b.data.device_type] ?? 3;
  if (ra !== rb) return ra - rb;
  return a.data.ip.localeCompare(b.data.ip, undefined, { numeric: true });
}

/** Computes a hierarchical top-down Dagre layout, packing large leaf fan-outs into compact multi-row grids. */
export function applyDagreLayout(nodes: AppNode[], edges: AppEdge[]): { nodes: AppNode[]; edges: AppEdge[] } {
  if (nodes.length === 0) {
    return { nodes, edges };
  }

  const nodeById = new Map<string, AppNode>(nodes.map((n) => [n.id, n]));
  const parentsOf = new Map<string, string[]>();
  const outDegree = new Map<string, number>();

  for (const e of edges) {
    if (!nodeById.has(e.source) || !nodeById.has(e.target) || e.source === e.target) continue;
    outDegree.set(e.source, (outDegree.get(e.source) ?? 0) + 1);
    const list = parentsOf.get(e.target) ?? [];
    list.push(e.source);
    parentsOf.set(e.target, list);
  }

  // Group strict leaf nodes (inDegree === 1 && outDegree === 0) by their single parent.
  const leavesByParent = new Map<string, AppNode[]>();
  for (const node of nodes) {
    const parents = parentsOf.get(node.id) ?? [];
    const out = outDegree.get(node.id) ?? 0;
    if (parents.length === 1 && out === 0) {
      const parentId = parents[0];
      const group = leavesByParent.get(parentId) ?? [];
      group.push(node);
      leavesByParent.set(parentId, group);
    }
  }

  const packedLeafIds = new Set<string>();
  const groupSpecs = new Map<string, { groupId: string; leaves: AppNode[]; cols: number; width: number; height: number }>();
  const cellW = NODE_WIDTH + 24;
  const cellH = NODE_HEIGHT + 28;

  for (const [parentId, leaves] of leavesByParent.entries()) {
    if (leaves.length <= LEAF_THRESHOLD) continue;
    const sortedLeaves = [...leaves].sort(compareNodes);
    const cols = Math.min(6, Math.max(3, Math.ceil(Math.sqrt(sortedLeaves.length * 1.3))));
    const rows = Math.ceil(sortedLeaves.length / cols);
    const width = cols * cellW - 24;
    const height = rows * cellH - 28;
    const groupId = `__group_${parentId}`;
    groupSpecs.set(parentId, { groupId, leaves: sortedLeaves, cols, width, height });
    for (const leaf of sortedLeaves) {
      packedLeafIds.add(leaf.id);
    }
  }

  const g = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
  g.setGraph({
    rankdir: "TB",
    nodesep: 48,
    ranksep: 90,
    marginx: 32,
    marginy: 32,
  });

  const nonPacked = nodes.filter((n) => !packedLeafIds.has(n.id)).sort(compareNodes);
  for (const node of nonPacked) {
    g.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  }

  for (const [parentId, spec] of groupSpecs.entries()) {
    g.setNode(spec.groupId, { width: spec.width, height: spec.height });
    if (g.hasNode(parentId)) {
      g.setEdge(parentId, spec.groupId);
    }
  }

  for (const edge of edges) {
    if (packedLeafIds.has(edge.source) || packedLeafIds.has(edge.target)) continue;
    if (g.hasNode(edge.source) && g.hasNode(edge.target)) {
      g.setEdge(edge.source, edge.target);
    }
  }

  dagre.layout(g);

  const positions = new Map<string, { x: number; y: number }>();

  for (const node of nonPacked) {
    const pos = g.node(node.id);
    if (pos) {
      positions.set(node.id, {
        x: pos.x - NODE_WIDTH / 2,
        y: pos.y - NODE_HEIGHT / 2,
      });
    }
  }

  for (const spec of groupSpecs.values()) {
    const boxPos = g.node(spec.groupId);
    if (!boxPos) continue;
    const originX = boxPos.x - spec.width / 2;
    const originY = boxPos.y - spec.height / 2;
    spec.leaves.forEach((leaf, idx) => {
      const col = idx % spec.cols;
      const row = Math.floor(idx / spec.cols);
      positions.set(leaf.id, {
        x: originX + col * cellW,
        y: originY + row * cellH,
      });
    });
  }

  const layoutedNodes = nodes.map((node) => {
    const pos = positions.get(node.id);
    return pos ? { ...node, position: pos } : node;
  });

  return { nodes: layoutedNodes, edges };
}
