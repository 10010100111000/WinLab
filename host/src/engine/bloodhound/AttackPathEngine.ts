import type { BhEdge, BhEdgeCategory, BhGraph, BhNode } from './DirectoryToGraphProjector';

export type BuiltInQueryId =
  | 'overview'
  | 'paths-to-hv'
  | 'dcsync'
  | 'acl-abuse'
  | 'kerberoastable'
  | 'dc-replication';

export interface BuiltInQueryDefinition {
  id: BuiltInQueryId;
  label: string;
  description: string;
}

export const BUILT_IN_BLOODHOUND_QUERIES: BuiltInQueryDefinition[] = [
  {
    id: 'overview',
    label: 'Full AD Topology',
    description: 'All projected domains, OUs, GPOs, computers, users, groups, and relationships.'
  },
  {
    id: 'paths-to-hv',
    label: 'Shortest Paths to High Value Targets',
    description: 'Highlights attack paths leading to Domain Admins, Enterprise Admins, and Domain roots.'
  },
  {
    id: 'acl-abuse',
    label: 'High-Risk ACL Permissions',
    description: 'Shows GenericAll, WriteDacl, WriteOwner, ForceChangePassword, and AddMember edges.'
  },
  {
    id: 'dcsync',
    label: 'DCSync Rights Principals',
    description: 'Identifies accounts with GetChanges + GetChangesAll or GenericAll over the domain.'
  },
  {
    id: 'kerberoastable',
    label: 'Kerberoastable & AS-REP Roastable Users',
    description: 'Highlights user accounts with SPNs or DONT_REQ_PREAUTH enabled.'
  },
  {
    id: 'dc-replication',
    label: 'Domain Controllers & Replication',
    description: 'Focuses on Domain Controllers and their AD replication topology.'
  }
];

export interface PathResult {
  nodeIds: Set<string>;
  edgeIds: Set<string>;
  hops: number;
}

export function findShortestPath(
  graph: BhGraph,
  sourceId: string,
  targetId: string,
  allowedCategories?: Set<BhEdgeCategory>
): PathResult | null {
  if (sourceId === targetId) {
    return { nodeIds: new Set([sourceId]), edgeIds: new Set(), hops: 0 };
  }

  const adj = new Map<string, BhEdge[]>();
  for (const edge of graph.edges) {
    if (allowedCategories && !allowedCategories.has(edge.category)) continue;
    const list = adj.get(edge.source) ?? [];
    list.push(edge);
    adj.set(edge.source, list);
  }

  const visited = new Set<string>([sourceId]);
  const parentEdge = new Map<string, BhEdge>();
  const queue: string[] = [sourceId];

  while (queue.length > 0) {
    const current = queue.shift()!;
    const outEdges = adj.get(current) ?? [];
    for (const edge of outEdges) {
      if (visited.has(edge.target)) continue;
      visited.add(edge.target);
      parentEdge.set(edge.target, edge);
      if (edge.target === targetId) {
        const nodeIds = new Set<string>([targetId]);
        const edgeIds = new Set<string>();
        let cursor = targetId;
        let hops = 0;
        while (cursor !== sourceId) {
          const e = parentEdge.get(cursor)!;
          edgeIds.add(e.id);
          nodeIds.add(e.source);
          cursor = e.source;
          hops += 1;
        }
        return { nodeIds, edgeIds, hops };
      }
      queue.push(edge.target);
    }
  }

  return null;
}

export function runBuiltInQuery(
  graph: BhGraph,
  queryId: BuiltInQueryId,
  allowedCategories?: Set<BhEdgeCategory>
): { visibleNodeIds: Set<string>; visibleEdgeIds: Set<string>; highlightNodeIds: Set<string> } {
  const allNodes = new Set(graph.nodes.map(n => n.id));
  const filteredEdges = graph.edges.filter(e => !allowedCategories || allowedCategories.has(e.category));

  if (queryId === 'overview') {
    return {
      visibleNodeIds: allNodes,
      visibleEdgeIds: new Set(filteredEdges.map(e => e.id)),
      highlightNodeIds: new Set()
    };
  }

  if (queryId === 'acl-abuse') {
    const aclEdges = filteredEdges.filter(e => e.category === 'acl');
    const nodeIds = new Set<string>();
    for (const e of aclEdges) {
      nodeIds.add(e.source);
      nodeIds.add(e.target);
    }
    return {
      visibleNodeIds: nodeIds,
      visibleEdgeIds: new Set(aclEdges.map(e => e.id)),
      highlightNodeIds: nodeIds
    };
  }

  if (queryId === 'dcsync') {
    const dcSyncEdges = filteredEdges.filter(
      e => e.kind === 'GetChanges' || e.kind === 'GetChangesAll' || (e.kind === 'GenericAll' && graph.nodes.find(n => n.id === e.target)?.kind === 'Domain')
    );
    const nodeIds = new Set<string>();
    const highlight = new Set<string>();
    for (const n of graph.nodes) {
      if (n.riskFlags.includes('DCSync')) {
        nodeIds.add(n.id);
        highlight.add(n.id);
      }
    }
    for (const e of dcSyncEdges) {
      nodeIds.add(e.source);
      nodeIds.add(e.target);
      highlight.add(e.source);
    }
    return {
      visibleNodeIds: nodeIds,
      visibleEdgeIds: new Set(dcSyncEdges.map(e => e.id)),
      highlightNodeIds: highlight
    };
  }

  if (queryId === 'kerberoastable') {
    const targets = graph.nodes.filter(
      n => n.riskFlags.includes('Kerberoastable') || n.riskFlags.includes('AS-REP Roastable')
    );
    const nodeIds = new Set(targets.map(n => n.id));
    return {
      visibleNodeIds: nodeIds,
      visibleEdgeIds: new Set(),
      highlightNodeIds: nodeIds
    };
  }

  if (queryId === 'dc-replication') {
    const dcNodes = graph.nodes.filter(
      n => n.kind === 'Domain' || (n.kind === 'Computer' && (n.riskFlags.some(f => f.startsWith('DC')) || graph.isPreviewFallback))
    );
    const nodeIds = new Set(dcNodes.map(n => n.id));
    const edgeIds = new Set(
      filteredEdges
        .filter(e => nodeIds.has(e.source) && nodeIds.has(e.target))
        .map(e => e.id)
    );
    return {
      visibleNodeIds: nodeIds,
      visibleEdgeIds: edgeIds,
      highlightNodeIds: new Set(dcNodes.filter(n => n.kind === 'Computer').map(n => n.id))
    };
  }

  // 'paths-to-hv'
  const hvTargets = graph.nodes.filter(n => n.highValue);
  const sources = graph.nodes.filter(n => !n.highValue && (n.kind === 'User' || n.kind === 'Computer' || n.kind === 'Group'));
  const attackCategories = allowedCategories ?? new Set<BhEdgeCategory>(['membership', 'acl']);
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();

  for (const src of sources) {
    for (const dst of hvTargets) {
      const path = findShortestPath(graph, src.id, dst.id, attackCategories);
      if (path && path.hops > 0) {
        for (const nid of path.nodeIds) nodeIds.add(nid);
        for (const eid of path.edgeIds) edgeIds.add(eid);
      }
    }
  }

  return {
    visibleNodeIds: nodeIds.size > 0 ? nodeIds : new Set(hvTargets.map(n => n.id)),
    visibleEdgeIds: edgeIds,
    highlightNodeIds: new Set(hvTargets.map(n => n.id))
  };
}

export function getNodeRelations(
  graph: BhGraph,
  nodeId: string
): {
  inbound: Array<{ edge: BhEdge; peer: BhNode }>;
  outbound: Array<{ edge: BhEdge; peer: BhNode }>;
} {
  const byId = new Map(graph.nodes.map(n => [n.id, n]));
  const inbound: Array<{ edge: BhEdge; peer: BhNode }> = [];
  const outbound: Array<{ edge: BhEdge; peer: BhNode }> = [];

  for (const edge of graph.edges) {
    if (edge.target === nodeId) {
      const peer = byId.get(edge.source);
      if (peer) inbound.push({ edge, peer });
    }
    if (edge.source === nodeId) {
      const peer = byId.get(edge.target);
      if (peer) outbound.push({ edge, peer });
    }
  }
  return { inbound, outbound };
}
