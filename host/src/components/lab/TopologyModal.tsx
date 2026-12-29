import { t } from '../../i18n';
import { useEffect, useRef, useState } from 'react';
import type { LabRecord, MachineRecord } from '../../types';
import { CloseIcon, TopologyIcon } from './icons';

interface TopologyModalProps {
  open: boolean;
  lab: LabRecord;
  machines: MachineRecord[];
  activeMachineId: string;
  onClose: () => void;
}

type NodeKind = 'domain' | 'computer' | 'user' | 'group';

const NODE_STYLE: Record<NodeKind, { fill: string; stroke: string; icon: string }> = {
  domain: { fill: 'rgba(139,92,246,.20)', stroke: '#a78bfa', icon: '#c4b5fd' },
  computer: { fill: 'rgba(239,68,68,.18)', stroke: '#f87171', icon: '#fca5a5' },
  user: { fill: 'rgba(56,189,248,.16)', stroke: '#38bdf8', icon: '#7dd3fc' },
  group: { fill: 'rgba(52,211,153,.15)', stroke: '#34d399', icon: '#6ee7b7' }
};

function NodeIcon({ type }: { type: NodeKind }) {
  switch (type) {
    case 'domain':
      return (
        <>
          <circle cx="12" cy="5" r="2.6" />
          <circle cx="5" cy="19" r="2.6" />
          <circle cx="19" cy="19" r="2.6" />
          <path d="M12 7.6v3.9M12 11.5 6.2 16.6M12 11.5l5.8 5.1" />
        </>
      );
    case 'computer':
      return (
        <>
          <rect x="3" y="4.5" width="18" height="12" rx="2" />
          <path d="M9.5 20.5h5M12 16.5v4" />
        </>
      );
    case 'user':
      return (
        <>
          <circle cx="12" cy="8" r="4" />
          <path d="M4.5 20.5c.8-3.8 3.8-5.7 7.5-5.7s6.7 1.9 7.5 5.7" />
        </>
      );
    case 'group':
      return (
        <>
          <circle cx="9" cy="8.5" r="3.4" />
          <path d="M2.8 19.8c.6-3.3 3-5 6.2-5s5.6 1.7 6.2 5" />
          <circle cx="17.2" cy="9.5" r="2.7" />
          <path d="M16.8 14.9c2.4.3 4.2 1.9 4.7 4.4" />
        </>
      );
  }
}

export function TopologyModal({
  open,
  lab,
  machines,
  activeMachineId,
  onClose
}: TopologyModalProps) {
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [size, setSize] = useState({ width: 980, height: 580 });

  useEffect(() => {
    if (!open) return;
    const measure = () => {
      if (!bodyRef.current) return;
      const rect = bodyRef.current.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setSize({ width: rect.width, height: rect.height });
      }
    };
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [open]);

  if (!open) return null;

  const domains = Object.values(lab.runtimeState.domains);
  const hasDomain = domains.length > 0;
  const domainLabel = domains[0]?.dnsName || '';
  const dcMachineIds = new Set(
    Object.values(lab.runtimeState.domainControllers).map(dc => dc.machineId)
  );

  const R = 27;
  const narrow = size.width < 640;

  // Dynamic layout supporting 1..N machines cleanly
  const nodes: Array<{
    id: string;
    type: NodeKind;
    label: string;
    sub: string;
    machineId?: string;
    powerState?: MachineRecord['powerState'];
    x: number;
    y: number;
  }> = [];

  if (narrow) {
    if (hasDomain) {
      nodes.push(
        { id: 'admin', type: 'user', label: 'Administrator', sub: 'User', x: 105, y: 105 },
        { id: 'da', type: 'group', label: 'Domain Admins', sub: 'Group', x: 290, y: 220 },
        { id: 'domain', type: 'domain', label: domainLabel, sub: 'Domain', x: 105, y: 350 }
      );
    }
    machines.forEach((m, idx) => {
      nodes.push({
        id: `m-${m.id}`,
        type: 'computer',
        label: m.displayName,
        sub: dcMachineIds.has(m.id) ? 'DC' : m.kind === 'windows-workstation' ? 'Workstation' : 'Server',
        machineId: m.id,
        powerState: m.powerState,
        x: idx % 2 === 0 ? 290 : 105,
        y: 480 + idx * 130
      });
    });
  } else {
    if (hasDomain) {
      nodes.push(
        { id: 'admin', type: 'user', label: 'Administrator', sub: 'User', x: 230, y: 180 },
        { id: 'da', type: 'group', label: 'Domain Admins', sub: 'Group', x: 400, y: 360 },
        { id: 'domain', type: 'domain', label: domainLabel, sub: 'Domain', x: 570, y: 360 }
      );
    }
    const total = Math.max(1, machines.length);
    const span = Math.min(420, Math.max(220, (total - 1) * 180));
    const startY = 360 - span / 2;
    machines.forEach((m, idx) => {
      const y = total === 1 ? 360 : startY + (span / (total - 1)) * idx;
      nodes.push({
        id: `m-${m.id}`,
        type: 'computer',
        label: m.displayName,
        sub: dcMachineIds.has(m.id) ? 'DC · DNS' : m.kind === 'windows-workstation' ? 'Workstation' : 'Server',
        machineId: m.id,
        powerState: m.powerState,
        x: hasDomain ? 850 : 570,
        y
      });
    });
  }

  const posById = new Map(nodes.map(n => [n.id, n]));

  const edges: Array<{ from: string; to: string; label: string; curve: number }> = hasDomain
    ? [
        { from: 'admin', to: 'da', label: 'MemberOf', curve: -26 },
        { from: 'domain', to: 'admin', label: 'Contains', curve: -46 },
        { from: 'domain', to: 'da', label: 'Contains', curve: 26 }
      ]
    : [];

  if (hasDomain) {
    machines.forEach((m, idx) => {
      const nodeId = `m-${m.id}`;
      edges.push(
        { from: 'da', to: nodeId, label: 'AdminTo', curve: idx % 2 === 0 ? -38 : 34 },
        { from: 'domain', to: nodeId, label: 'Contains', curve: idx % 2 === 0 ? -22 : 22 }
      );
      if (idx === 0) {
        edges.push({ from: 'admin', to: nodeId, label: 'HasSession', curve: -95 });
      }
    });
  }

  // Replication edges between real DCs
  const dcNodes = machines.filter(m => dcMachineIds.has(m.id));
  if (dcNodes.length >= 2) {
    for (let i = 0; i < dcNodes.length - 1; i += 1) {
      edges.push(
        { from: `m-${dcNodes[i].id}`, to: `m-${dcNodes[i + 1].id}`, label: 'Replication', curve: 58 },
        { from: `m-${dcNodes[i + 1].id}`, to: `m-${dcNodes[i].id}`, label: '', curve: 58 }
      );
    }
  }

  const xs = nodes.map(n => n.x);
  const ys = nodes.map(n => n.y);
  const minX = Math.min(...xs) - 110;
  const maxX = Math.max(...xs) + 110;
  const minY = Math.min(...ys) - 90;
  const maxY = Math.max(...ys) + 110;
  const boundsW = Math.max(420, maxX - minX);
  const boundsH = Math.max(420, maxY - minY);
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  const k = Math.max(0.3, Math.min(1.4, Math.min(size.width / boundsW, size.height / boundsH)));
  const vx = size.width / 2 - cx * k;
  const vy = size.height / 2 - cy * k;

  return (
    <div className="topo-overlay" role="dialog" aria-modal="true" aria-label={t('AD Topology graph')}>
      <div className="topo-head">
        <div className="topo-title">
          <span className="topo-mark" aria-hidden="true">
            <TopologyIcon size={19} />
          </span>
          <div>
            <h2>{t('AD Topology')}</h2>
            <span>{hasDomain ? `${domainLabel} · BloodHound-style graph` : t('No domain created yet')}</span>
          </div>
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

      <div className="topo-body" ref={bodyRef}>
        <div className="topo-canvas">
          <svg role="img" aria-label={`Active Directory topology graph for ${domainLabel}`}>
            <defs>
              <marker
                id="topoArrow"
                viewBox="0 0 10 10"
                refX="8.5"
                refY="5"
                markerWidth="6.5"
                markerHeight="6.5"
                orient="auto-start-reverse"
              >
                <path d="M0 0L10 5L0 10z" fill="#6b7684" />
              </marker>
            </defs>
            <g transform={`translate(${vx.toFixed(1)} ${vy.toFixed(1)}) scale(${k.toFixed(3)})`}>
              {edges.map((edge, idx) => {
                const a = posById.get(edge.from);
                const b = posById.get(edge.to);
                if (!a || !b) return null;
                const dx = b.x - a.x;
                const dy = b.y - a.y;
                const len = Math.hypot(dx, dy) || 1;
                const ux = dx / len;
                const uy = dy / len;
                const x1 = a.x + ux * (R + 3);
                const y1 = a.y + uy * (R + 3);
                const x2 = b.x - ux * (R + 7);
                const y2 = b.y - uy * (R + 7);
                const mx = (x1 + x2) / 2 - uy * edge.curve;
                const my = (y1 + y2) / 2 + ux * edge.curve;
                const lx = 0.25 * x1 + 0.5 * mx + 0.25 * x2;
                const ly = 0.25 * y1 + 0.5 * my + 0.25 * y2 - 5;
                return (
                  <g className="topo-edge" key={`${edge.from}-${edge.to}-${idx}`}>
                    <path
                      d={`M${x1.toFixed(1)} ${y1.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`}
                      markerEnd="url(#topoArrow)"
                    />
                    {edge.label && (
                      <text x={lx.toFixed(1)} y={ly.toFixed(1)}>
                        {edge.label}
                      </text>
                    )}
                  </g>
                );
              })}

              {nodes.map(node => {
                const style = NODE_STYLE[node.type];
                const isActive = node.machineId != null && node.machineId === activeMachineId;
                return (
                  <g
                    key={node.id}
                    className={`topo-node${isActive ? ' active' : ''}`}
                    transform={`translate(${node.x} ${node.y})`}
                  >
                    <circle className="machine-ring" r="34" />
                    <circle className="node-circle" r={R} fill={style.fill} stroke={style.stroke} />
                    <g
                      transform="translate(-11 -11) scale(0.917)"
                      fill="none"
                      stroke={style.icon}
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <NodeIcon type={node.type} />
                    </g>
                    {node.type === 'computer' && (
                      <circle
                        cx="19"
                        cy="-19"
                        r="4.5"
                        fill={node.powerState === 'running' ? '#22c55e' : '#6b7280'}
                        stroke="#0b0f14"
                        strokeWidth="1.6"
                      />
                    )}
                    <text className="g-label" y={R + 17}>
                      {node.label}
                    </text>
                    <text className="g-sub" y={R + 32}>
                      {node.sub}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {!hasDomain && (
          <div className="topo-empty-state" role="status">
            <strong>{t('No domain created yet')}</strong>
            <span>{t('Promote a domain controller first. Only the lab machines exist so far, so there are no AD relationships to show.')}</span>
          </div>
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
        </div>
      </div>
    </div>
  );
}
