import { t } from '../../i18n';
import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core } from 'cytoscape';
import type { LabRecord, MachineRecord } from '../../types';
import {
  exportToOpenGraphJson,
  projectLabToBloodHoundGraph,
  type BhEdgeCategory,
  type BhNodeKind
} from '../../engine/bloodhound/DirectoryToGraphProjector';
import {
  BUILT_IN_BLOODHOUND_QUERIES,
  findShortestPath,
  getNodeRelations,
  runBuiltInQuery,
  type BuiltInQueryId
} from '../../engine/bloodhound/AttackPathEngine';
import type { LsassLogonSession } from '../../engine/security/LsassSessionEngine';
import { CloseIcon, TopologyIcon } from '../lab/icons';

export interface BloodHoundModalProps {
  open: boolean;
  lab: LabRecord;
  machines: MachineRecord[];
  activeMachineId: string;
  lsassSessions?: LsassLogonSession[];
  onClose: () => void;
  onSelectMachine?: (machineId: string) => void;
}

const NODE_COLORS: Record<BhNodeKind, { bg: string; border: string }> = {
  Domain: { bg: '#3b2d63', border: '#a78bfa' },
  Computer: { bg: '#5a2629', border: '#f87171' },
  User: { bg: '#16425b', border: '#38bdf8' },
  Group: { bg: '#16493a', border: '#34d399' },
  OU: { bg: '#563c14', border: '#fbbf24' },
  GPO: { bg: '#144947', border: '#2dd4bf' }
};

const ALL_CATEGORIES: Array<{ id: BhEdgeCategory; label: string }> = [
  { id: 'structure', label: t('Structure') },
  { id: 'membership', label: t('Membership') },
  { id: 'acl', label: 'ACL' },
  { id: 'session', label: t('Sessions') },
  { id: 'replication', label: t('Replication') }
];

export default function BloodHoundModal({
  open,
  lab,
  machines,
  activeMachineId,
  lsassSessions = [],
  onClose,
  onSelectMachine
}: BloodHoundModalProps) {
  const cyContainerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  const [queryId, setQueryId] = useState<BuiltInQueryId>('overview');
  const [searchText, setSearchText] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [pathSource, setPathSource] = useState('');
  const [pathTarget, setPathTarget] = useState('');
  const [enabledCategories, setEnabledCategories] = useState<Set<BhEdgeCategory>>(
    () => new Set<BhEdgeCategory>(['structure', 'membership', 'acl', 'session', 'replication'])
  );

  const graph = useMemo(
    () => projectLabToBloodHoundGraph(lab, machines, lsassSessions),
    [lab, machines, lsassSessions]
  );

  const activePath = useMemo(() => {
    if (!pathSource || !pathTarget) return null;
    return findShortestPath(graph, pathSource, pathTarget, enabledCategories);
  }, [graph, pathSource, pathTarget, enabledCategories]);

  const queryView = useMemo(
    () => runBuiltInQuery(graph, queryId, enabledCategories),
    [graph, queryId, enabledCategories]
  );

  const selectedNode = useMemo(
    () => graph.nodes.find(n => n.id === selectedNodeId) ?? null,
    [graph.nodes, selectedNodeId]
  );

  const selectedRelations = useMemo(
    () => (selectedNodeId ? getNodeRelations(graph, selectedNodeId) : null),
    [graph, selectedNodeId]
  );

  const searchMatches = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return [];
    return graph.nodes
      .filter(n => n.label.toLowerCase().includes(q) || n.kind.toLowerCase().includes(q))
      .slice(0, 8);
  }, [graph.nodes, searchText]);

  // Build / refresh Cytoscape instance when modal opens or graph/filter changes
  useEffect(() => {
    if (!open || !cyContainerRef.current) return;

    const visibleNodes = graph.nodes.filter(n => queryView.visibleNodeIds.has(n.id));
    const visibleEdges = graph.edges.filter(
      e =>
        queryView.visibleEdgeIds.has(e.id) &&
        queryView.visibleNodeIds.has(e.source) &&
        queryView.visibleNodeIds.has(e.target)
    );

    const elements = [
      ...visibleNodes.map(n => {
        const colors = NODE_COLORS[n.kind];
        const classes: string[] = [];
        if (n.highValue) classes.push('high-value');
        if (n.machineId && n.machineId === activeMachineId) classes.push('active-machine');
        if (activePath) {
          classes.push(activePath.nodeIds.has(n.id) ? 'path-hit' : 'dimmed');
        } else if (queryView.highlightNodeIds.has(n.id)) {
          classes.push('query-hit');
        }
        return {
          data: {
            id: n.id,
            label: n.label,
            kind: n.kind,
            bg: colors.bg,
            border: colors.border
          },
          classes: classes.join(' ')
        };
      }),
      ...visibleEdges.map(e => {
        const classes: string[] = [`cat-${e.category}`];
        if (activePath) {
          classes.push(activePath.edgeIds.has(e.id) ? 'path-hit' : 'dimmed');
        }
        return {
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.kind
          },
          classes: classes.join(' ')
        };
      })
    ];

    const cy = cytoscape({
      container: cyContainerRef.current,
      elements,
      minZoom: 0.25,
      maxZoom: 2.5,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(bg)',
            'border-color': 'data(border)',
            'border-width': 2.2,
            width: 46,
            height: 46,
            label: 'data(label)',
            color: '#e6edf3',
            'font-size': 12,
            'font-weight': 600,
            'font-family': 'Inter, system-ui, sans-serif',
            'text-valign': 'bottom',
            'text-margin-y': 7,
            'text-outline-color': '#0b0f14',
            'text-outline-width': 3
          }
        },
        {
          selector: 'node.high-value',
          style: {
            'border-color': '#f59e0b',
            'border-width': 3.2,
            width: 52,
            height: 52
          }
        },
        {
          selector: 'node.active-machine',
          style: {
            'overlay-color': '#ff5c33',
            'overlay-opacity': 0.16,
            'overlay-padding': 7
          }
        },
        {
          selector: 'node.path-hit, node.query-hit',
          style: {
            'border-color': '#ff5c33',
            'border-width': 3.5
          }
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': '#ffffff',
            'border-width': 3.5
          }
        },
        {
          selector: 'node.dimmed',
          style: {
            opacity: 0.2
          }
        },
        {
          selector: 'edge',
          style: {
            width: 1.7,
            'line-color': '#55606e',
            'target-arrow-color': '#6b7684',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.9,
            'curve-style': 'bezier',
            label: 'data(label)',
            color: '#9aa4b2',
            'font-size': 10,
            'text-background-color': '#0b0f14',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px'
          }
        },
        {
          selector: 'edge.cat-acl',
          style: {
            'line-color': '#f87171',
            'target-arrow-color': '#f87171',
            'line-style': 'dashed'
          }
        },
        {
          selector: 'edge.cat-replication',
          style: {
            'line-color': '#a78bfa',
            'target-arrow-color': '#a78bfa'
          }
        },
        {
          selector: 'edge.cat-session',
          style: {
            'line-color': '#fbbf24',
            'target-arrow-color': '#fbbf24',
            'line-style': 'dotted'
          }
        },
        {
          selector: 'edge.path-hit',
          style: {
            width: 3,
            'line-color': '#ff5c33',
            'target-arrow-color': '#ff5c33',
            color: '#ffd0c2',
            'z-index': 20
          }
        },
        {
          selector: 'edge.dimmed',
          style: {
            opacity: 0.12
          }
        }
      ],
      layout: {
        name: visibleNodes.length <= 12 ? 'breadthfirst' : 'cose',
        directed: true,
        padding: 46,
        spacingFactor: 1.45,
        animate: false
      }
    });

    cy.on('tap', 'node', event => {
      setSelectedNodeId(event.target.id());
    });

    cy.on('tap', event => {
      if (event.target === cy) setSelectedNodeId(null);
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [open, graph, queryView, activePath, activeMachineId]);

  if (!open) return null;

  const focusNode = (nodeId: string) => {
    setSelectedNodeId(nodeId);
    setSearchText('');
    const cy = cyRef.current;
    if (!cy) return;
    const target = cy.getElementById(nodeId);
    if (target.length > 0) {
      cy.elements().unselect();
      target.select();
      cy.animate({ center: { eles: target }, zoom: Math.max(cy.zoom(), 1.15) }, { duration: 240 });
    }
  };

  const toggleCategory = (cat: BhEdgeCategory) => {
    setEnabledCategories(prev => {
      const next = new Set(prev);
      if (next.has(cat)) next.delete(cat);
      else next.add(cat);
      return next;
    });
  };

  const handleExportJson = () => {
    const payload = exportToOpenGraphJson(graph);
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `winlab-bloodhound-${graph.domainName}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="topo-overlay" role="dialog" aria-modal="true" aria-label={t('BloodHound AD Graph')}>
      <div className="topo-head bh-head">
        <div className="topo-title">
          <span className="topo-mark" aria-hidden="true">
            <TopologyIcon size={19} />
          </span>
          <div>
            <h2>{t('AD Topology')}</h2>
            <span>
              {graph.hasDomain
                ? `${graph.domainName} · ${graph.nodes.length} nodes · ${graph.edges.length} edges`
                : t('No domain created yet')}
            </span>
          </div>
        </div>

        <div className="bh-toolbar">
          <div className="bh-search-wrap">
            <input
              type="search"
              className="bh-input"
              placeholder={t('Search user, group, computer…')}
              value={searchText}
              onChange={e => setSearchText(e.target.value)}
            />
            {searchMatches.length > 0 && (
              <div className="bh-search-results">
                {searchMatches.map(node => (
                  <button key={node.id} type="button" onClick={() => focusNode(node.id)}>
                    <span>{node.label}</span>
                    <small>{node.kind}</small>
                  </button>
                ))}
              </div>
            )}
          </div>

          <select
            className="bh-select"
            aria-label={t('BloodHound query')}
            value={queryId}
            onChange={e => {
              setQueryId(e.target.value as BuiltInQueryId);
              setPathSource('');
              setPathTarget('');
            }}
          >
            {BUILT_IN_BLOODHOUND_QUERIES.map(q => (
              <option key={q.id} value={q.id}>
                {q.label}
              </option>
            ))}
          </select>

          <button type="button" className="outline-btn bh-export-btn" onClick={handleExportJson}>
            Export JSON
          </button>
        </div>

        <button
          className="icon-btn topo-close"
          type="button"
          aria-label={t('Close topology and return to the lab')}
          onClick={onClose}
        >
          <CloseIcon size={20} />
        </button>
      </div>

      <div className="topo-body">
        <div className="bh-floating-controls">
          <div className="bh-chips">
            {ALL_CATEGORIES.map(cat => (
              <button
                key={cat.id}
                type="button"
                className={`bh-chip${enabledCategories.has(cat.id) ? ' active' : ''}`}
                onClick={() => toggleCategory(cat.id)}
              >
                {cat.label}
              </button>
            ))}
            <button
              type="button"
              className="bh-chip"
              onClick={() => cyRef.current?.fit(undefined, 42)}
            >
              Fit view
            </button>
          </div>

          <div className="bh-pathbar">
            <select
              className="bh-select small"
              aria-label={t('Path start node')}
              value={pathSource}
              onChange={e => setPathSource(e.target.value)}
            >
              <option value="">{t('Path from…')}</option>
              {graph.nodes.map(n => (
                <option key={n.id} value={n.id}>
                  {n.label} ({n.kind})
                </option>
              ))}
            </select>
            <span className="bh-arrow">→</span>
            <select
              className="bh-select small"
              aria-label={t('Path target node')}
              value={pathTarget}
              onChange={e => setPathTarget(e.target.value)}
            >
              <option value="">{t('Path to…')}</option>
              {graph.nodes.map(n => (
                <option key={n.id} value={n.id}>
                  {n.label} ({n.kind})
                </option>
              ))}
            </select>
            {(pathSource || pathTarget) && (
              <button
                type="button"
                className="bh-chip"
                onClick={() => {
                  setPathSource('');
                  setPathTarget('');
                }}
              >
                Clear
              </button>
            )}
            {pathSource && pathTarget && (
              <span className={`bh-path-badge ${activePath ? 'hit' : 'miss'}`}>
                {activePath ? `${activePath.hops} hop${activePath.hops === 1 ? '' : 's'}` : t('No path')}
              </span>
            )}
          </div>
        </div>

        <div className="topo-canvas" ref={cyContainerRef} />

        {!graph.hasDomain && (
          <div className="topo-empty-state" role="status">
            <strong>{t('No domain created yet')}</strong>
            <span>{t('Promote a domain controller first. Only the lab machines exist so far, so there are no AD relationships to show.')}</span>
          </div>
        )}

        {selectedNode && selectedRelations && (
          <aside className="bh-inspector" aria-label={t('Node details')}>
            <div className="bh-inspector-head">
              <div>
                <span className="bh-kind-pill">{selectedNode.kind}</span>
                {selectedNode.highValue && <span className="bh-hv-pill">{t('High Value')}</span>}
                <h3>{selectedNode.label}</h3>
                <div className="bh-sub">{selectedNode.sublabel}</div>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label={t('Close inspector')}
                onClick={() => setSelectedNodeId(null)}
              >
                <CloseIcon size={16} />
              </button>
            </div>

            {selectedNode.riskFlags.length > 0 && (
              <div className="bh-risk-row">
                {selectedNode.riskFlags.map(flag => (
                  <span key={flag} className="bh-risk-badge">
                    {flag}
                  </span>
                ))}
              </div>
            )}

            <div className="bh-inspector-actions">
              <button
                type="button"
                className="bh-chip"
                onClick={() => setPathSource(selectedNode.id)}
              >
                Set Start
              </button>
              <button
                type="button"
                className="bh-chip"
                onClick={() => setPathTarget(selectedNode.id)}
              >
                Set Target
              </button>
              {selectedNode.machineId && onSelectMachine && (
                <button
                  type="button"
                  className="bh-chip active"
                  onClick={() => {
                    onSelectMachine(selectedNode.machineId!);
                    onClose();
                  }}
                >
                  Open VM
                </button>
              )}
            </div>

            <div className="bh-section-title">{t('Properties')}</div>
            <dl className="bh-props">
              {Object.entries(selectedNode.properties).map(([key, val]) => (
                <div key={key} className="bh-prop-row">
                  <dt>{key}</dt>
                  <dd>{String(val)}</dd>
                </div>
              ))}
            </dl>

            <div className="bh-section-title">
              Outbound ({selectedRelations.outbound.length})
            </div>
            <div className="bh-rel-list">
              {selectedRelations.outbound.length === 0 ? (
                <span className="bh-empty">{t('None')}</span>
              ) : (
                selectedRelations.outbound.map(({ edge, peer }) => (
                  <button
                    key={edge.id}
                    type="button"
                    className="bh-rel-item"
                    onClick={() => focusNode(peer.id)}
                  >
                    <span className="bh-rel-edge">{edge.kind}</span>
                    <span>→ {peer.label}</span>
                  </button>
                ))
              )}
            </div>

            <div className="bh-section-title">
              Inbound ({selectedRelations.inbound.length})
            </div>
            <div className="bh-rel-list">
              {selectedRelations.inbound.length === 0 ? (
                <span className="bh-empty">{t('None')}</span>
              ) : (
                selectedRelations.inbound.map(({ edge, peer }) => (
                  <button
                    key={edge.id}
                    type="button"
                    className="bh-rel-item"
                    onClick={() => focusNode(peer.id)}
                  >
                    <span>{peer.label}</span>
                    <span className="bh-rel-edge">-{edge.kind}→</span>
                  </button>
                ))
              )}
            </div>
          </aside>
        )}

        <div className="topo-legend" aria-hidden="true">
          <span>
            <i style={{ background: '#a78bfa' }} />
            Domain
          </span>
          <span>
            <i style={{ background: '#f87171' }} />
            Computer
          </span>
          <span>
            <i style={{ background: '#38bdf8' }} />
            User
          </span>
          <span>
            <i style={{ background: '#34d399' }} />
            Group
          </span>
          <span>
            <i style={{ background: '#fbbf24' }} />
            OU
          </span>
          <span>
            <i style={{ background: '#2dd4bf' }} />
            GPO
          </span>
        </div>
      </div>
    </div>
  );
}
