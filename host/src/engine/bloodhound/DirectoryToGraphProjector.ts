import type {
  DirectoryObjectRecord,
  LabRecord,
  MachineRecord,
  SecurityDescriptor
} from '../../types';

import type { LsassLogonSession } from '../security/LsassSessionEngine';

export type BhNodeKind = 'Domain' | 'OU' | 'GPO' | 'Computer' | 'User' | 'Group';

export type BhEdgeCategory = 'structure' | 'membership' | 'acl' | 'replication' | 'session';

export type BhEdgeKind =
  | 'Contains'
  | 'MemberOf'
  | 'GpLink'
  | 'Replication'
  | 'HasSession'
  | 'GenericAll'
  | 'WriteDacl'
  | 'WriteOwner'
  | 'GenericWrite'
  | 'ForceChangePassword'
  | 'AddMember'
  | 'GetChanges'
  | 'GetChangesAll'
  | 'Owns'
  | 'AdminTo';

export interface BhNode {
  id: string;
  kind: BhNodeKind;
  label: string;
  sublabel: string;
  sid?: string;
  dn?: string;
  highValue: boolean;
  owned?: boolean;
  machineId?: string;
  powerState?: MachineRecord['powerState'];
  riskFlags: string[];
  properties: Record<string, string | number | boolean>;
}

export interface BhEdge {
  id: string;
  source: string;
  target: string;
  kind: BhEdgeKind;
  category: BhEdgeCategory;
}

export interface BhGraph {
  domainName: string;
  isPreviewFallback: boolean;
  nodes: BhNode[];
  edges: BhEdge[];
}

// Well-known AD access masks & extended right GUIDs
const GENERIC_ALL = 0x10000000;
const STANDARD_ALL_DS = 0x000f01ff;
const WRITE_DACL = 0x00040000;
const WRITE_OWNER = 0x00080000;
const GENERIC_WRITE = 0x40000000;
const ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100;
const ADS_RIGHT_DS_WRITE_PROP = 0x00000020;

const GUID_FORCE_CHANGE_PASSWORD = '00299570-246d-11d0-a768-00aa006e0529';
const GUID_MEMBER_ATTR = 'bf9679c0-0de6-11d0-a285-00aa003049e2';
const GUID_GET_CHANGES = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2';
const GUID_GET_CHANGES_ALL = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2';

const HIGH_VALUE_GROUP_NAMES = new Set([
  'domain admins',
  'enterprise admins',
  'administrators',
  'schema admins',
  'domain controllers',
  'account operators',
  'backup operators',
  'server operators',
  'print operators',
  'dnsadmins',
  'cert publishers'
]);

function firstStringAttr(obj: DirectoryObjectRecord, ...names: string[]): string | undefined {
  for (const name of names) {
    const vals = obj.attributes[name];
    if (Array.isArray(vals) && vals.length > 0) {
      const first = vals[0];
      if (first && typeof first.value === 'string' && first.value.trim()) {
        return first.value;
      }
    }
  }
  return undefined;
}

function firstNumberAttr(obj: DirectoryObjectRecord, name: string): number | undefined {
  const vals = obj.attributes[name];
  if (!Array.isArray(vals) || vals.length === 0) return undefined;
  const n = Number(vals[0]?.value);
  return Number.isFinite(n) ? n : undefined;
}

function classifyObject(obj: DirectoryObjectRecord): BhNodeKind | null {
  const classes = new Set(obj.objectClasses.map(c => c.toLowerCase()));
  if (classes.has('domaindns') || classes.has('domain')) return 'Domain';
  if (classes.has('organizationalunit')) return 'OU';
  if (classes.has('grouppolicycontainer')) return 'GPO';
  if (classes.has('computer')) return 'Computer';
  if (classes.has('user')) return 'User';
  if (classes.has('group')) return 'Group';
  return null;
}

function extractAclEdgeKinds(ace: SecurityDescriptor['dacl'][number]): BhEdgeKind[] {
  if (ace.aceType !== 'allow') return [];
  const mask = ace.accessMask >>> 0;
  const guid = ace.objectTypeGuid?.toLowerCase();
  const kinds: BhEdgeKind[] = [];

  if ((mask & GENERIC_ALL) !== 0 || (mask & STANDARD_ALL_DS) === STANDARD_ALL_DS) {
    kinds.push('GenericAll');
    return kinds;
  }
  if ((mask & WRITE_DACL) !== 0) kinds.push('WriteDacl');
  if ((mask & WRITE_OWNER) !== 0) kinds.push('WriteOwner');
  if ((mask & GENERIC_WRITE) !== 0) kinds.push('GenericWrite');

  if ((mask & ADS_RIGHT_DS_CONTROL_ACCESS) !== 0 && guid) {
    if (guid === GUID_FORCE_CHANGE_PASSWORD) kinds.push('ForceChangePassword');
    if (guid === GUID_GET_CHANGES) kinds.push('GetChanges');
    if (guid === GUID_GET_CHANGES_ALL) kinds.push('GetChangesAll');
  }
  if ((mask & ADS_RIGHT_DS_WRITE_PROP) !== 0 && guid === GUID_MEMBER_ATTR) {
    kinds.push('AddMember');
  }
  return kinds;
}

/**
 * Projects live WinLab DirectoryEngine state into a BloodHound-compatible graph.
 * When no AD forest has been promoted yet, falls back to a clean preview graph
 * built from the Lab's real machines so the view is immediately usable.
 */
export function projectLabToBloodHoundGraph(
  lab: LabRecord,
  machines: MachineRecord[],
  fallbackDomain: string,
  lsassSessions: LsassLogonSession[] = []
): BhGraph {
  const domains = Object.values(lab.runtimeState.domains);
  const replicas = Object.values(lab.runtimeState.directoryReplicas);
  const dcs = Object.values(lab.runtimeState.domainControllers);

  if (domains.length === 0 || replicas.length === 0) {
    return buildPreviewGraph(machines, fallbackDomain);
  }

  const primaryDomain = domains[0];
  const domainName = primaryDomain.dnsName;

  const dcByMachineName = new Map<string, { machine: MachineRecord; isGc: boolean }>();
  const machineByName = new Map<string, MachineRecord>();
  for (const m of machines) {
    machineByName.set(m.displayName.toLowerCase(), m);
    const dc = dcs.find(d => d.machineId === m.id);
    if (dc) dcByMachineName.set(m.displayName.toLowerCase(), { machine: m, isGc: dc.isGlobalCatalog });
  }

  // Deduplicate live objects & security descriptors across replicas
  const objectsById = new Map<string, DirectoryObjectRecord>();
  const sdsById = new Map<string, SecurityDescriptor>();
  const activeLinks: Array<{ source: string; target: string; kind: 'member' | 'gpo-link' }> = [];
  const linkDedupe = new Set<string>();

  for (const replica of replicas) {
    for (const [sdId, sd] of Object.entries(replica.securityDescriptors)) {
      if (!sdsById.has(sdId)) sdsById.set(sdId, sd);
    }
    for (const obj of Object.values(replica.objects)) {
      if (obj.lifecycle !== 'live' || obj.isDeletedObjectsContainer) continue;
      if (!objectsById.has(obj.id)) objectsById.set(obj.id, obj);
    }
    for (const link of Object.values(replica.linkedValues)) {
      if (link.timeDeleted != null || (link.deactivatedByDeletionOf && link.deactivatedByDeletionOf.length > 0)) {
        continue;
      }
      if (link.kind !== 'member' && link.kind !== 'gpo-link') continue;
      const key = `${link.kind}:${link.sourceObjectId}:${link.targetObjectId}`;
      if (!linkDedupe.has(key)) {
        linkDedupe.add(key);
        activeLinks.push({ source: link.sourceObjectId, target: link.targetObjectId, kind: link.kind });
      }
    }
  }

  const nodes: BhNode[] = [];
  const nodeById = new Map<string, BhNode>();
  const nodeIdBySid = new Map<string, string>();
  const domainRootIds: string[] = [];

  for (const obj of objectsById.values()) {
    const kind = classifyObject(obj);
    if (!kind) continue;

    const sam = firstStringAttr(obj, 'sAMAccountName');
    const displayName =
      kind === 'Domain'
        ? domains.find(d => d.rootObjectId === obj.id)?.dnsName || obj.rdnValue
        : firstStringAttr(obj, 'displayName', 'cn', 'ou', 'name') || sam || obj.rdnValue;

    const uac = firstNumberAttr(obj, 'userAccountControl') ?? 0;
    const spns = obj.attributes.servicePrincipalName ?? [];
    const riskFlags: string[] = [];

    if (kind === 'User') {
      if (spns.length > 0 && sam?.toLowerCase() !== 'krbtgt') riskFlags.push('Kerberoastable');
      if ((uac & 0x400000) !== 0) riskFlags.push('AS-REP Roastable');
      if ((uac & 0x80000) !== 0) riskFlags.push('Unconstrained Delegation');
    }
    if (kind === 'Computer' && (uac & 0x80000) !== 0) {
      riskFlags.push('Unconstrained Delegation');
    }

    const cleanComputerName = (sam ? sam.replace(/\$$/, '') : displayName).toLowerCase();
    const matchedMachine = kind === 'Computer' ? machineByName.get(cleanComputerName) : undefined;
    const dcInfo = kind === 'Computer' ? dcByMachineName.get(cleanComputerName) : undefined;
    if (dcInfo) {
      riskFlags.push(dcInfo.isGc ? 'DC · GC' : 'DC');
    }

    const highValue =
      kind === 'Domain' ||
      (kind === 'Group' && HIGH_VALUE_GROUP_NAMES.has(displayName.toLowerCase())) ||
      !!dcInfo;

    const sublabel =
      kind === 'Computer' && dcInfo
        ? dcInfo.isGc
          ? 'DC · GC'
          : 'Domain Controller'
        : kind;

    const node: BhNode = {
      id: obj.id,
      kind,
      label: displayName,
      sublabel,
      sid: obj.objectSid,
      dn: obj.distinguishedName,
      highValue,
      machineId: matchedMachine?.id,
      powerState: matchedMachine?.powerState,
      riskFlags,
      properties: {
        distinguishedName: obj.distinguishedName,
        ...(obj.objectSid ? { objectSid: obj.objectSid } : {}),
        ...(sam ? { sAMAccountName: sam } : {}),
        ...(uac ? { userAccountControl: uac } : {}),
        highValue
      }
    };

    nodes.push(node);
    nodeById.set(node.id, node);
    if (obj.objectSid) nodeIdBySid.set(obj.objectSid, node.id);
    if (kind === 'Domain') domainRootIds.push(node.id);
  }

  const edges: BhEdge[] = [];
  const edgeDedupe = new Set<string>();
  const addEdge = (source: string, target: string, kind: BhEdgeKind, category: BhEdgeCategory) => {
    if (source === target || !nodeById.has(source) || !nodeById.has(target)) return;
    const key = `${source}->${target}:${kind}`;
    if (edgeDedupe.has(key)) return;
    edgeDedupe.add(key);
    edges.push({ id: `e-${edges.length + 1}`, source, target, kind, category });
  };

  // 1. Structure edges (Contains)
  const defaultDomainRootId = domainRootIds[0];
  for (const obj of objectsById.values()) {
    if (!nodeById.has(obj.id)) continue;
    if (obj.parentId && nodeById.has(obj.parentId)) {
      addEdge(obj.parentId, obj.id, 'Contains', 'structure');
    } else if (defaultDomainRootId && obj.id !== defaultDomainRootId) {
      addEdge(defaultDomainRootId, obj.id, 'Contains', 'structure');
    }
  }

  // 2. Membership & GPO link edges
  for (const link of activeLinks) {
    if (link.kind === 'member') {
      // Directory stores group -> member; BloodHound edge is member -[:MemberOf]-> group
      addEdge(link.target, link.source, 'MemberOf', 'membership');
    } else if (link.kind === 'gpo-link') {
      // GPO applies to OU/Domain: GPO -[:GpLink]-> Container
      addEdge(link.target, link.source, 'GpLink', 'structure');
    }
  }

  // 3. ACL edges from Security Descriptors
  const dcSyncTracker = new Map<string, { changes: boolean; changesAll: boolean }>();
  for (const obj of objectsById.values()) {
    if (!nodeById.has(obj.id) || !obj.securityDescriptorId) continue;
    const sd = sdsById.get(obj.securityDescriptorId);
    if (!sd) continue;

    if (sd.ownerSid) {
      const ownerNodeId = nodeIdBySid.get(sd.ownerSid);
      if (ownerNodeId && !nodeById.get(ownerNodeId)?.highValue) {
        addEdge(ownerNodeId, obj.id, 'Owns', 'acl');
      }
    }

    for (const ace of sd.dacl) {
      const trusteeNodeId = nodeIdBySid.get(ace.trusteeSid);
      if (!trusteeNodeId) continue;
      const edgeKinds = extractAclEdgeKinds(ace);
      for (const ek of edgeKinds) {
        addEdge(trusteeNodeId, obj.id, ek, 'acl');
        if (ek === 'GetChanges' || ek === 'GetChangesAll') {
          const prev = dcSyncTracker.get(trusteeNodeId) ?? { changes: false, changesAll: false };
          if (ek === 'GetChanges') prev.changes = true;
          if (ek === 'GetChangesAll') prev.changesAll = true;
          dcSyncTracker.set(trusteeNodeId, prev);
        }
      }
    }
  }

  for (const [nodeId, status] of dcSyncTracker.entries()) {
    if (status.changes && status.changesAll) {
      const node = nodeById.get(nodeId);
      if (node && !node.riskFlags.includes('DCSync')) {
        node.riskFlags.push('DCSync');
      }
    }
  }

  // 4. Replication edges between active Domain Controllers in the same domain
  const dcsByDomain = new Map<string, string[]>();
  for (const dc of dcs) {
    const machine = machines.find(m => m.id === dc.machineId);
    if (!machine) continue;
    const compNode = nodes.find(n => n.kind === 'Computer' && n.machineId === machine.id);
    if (!compNode) continue;
    const list = dcsByDomain.get(dc.domainId) ?? [];
    list.push(compNode.id);
    dcsByDomain.set(dc.domainId, list);
  }
  for (const dcIds of dcsByDomain.values()) {
    for (let i = 0; i < dcIds.length; i += 1) {
      for (let j = i + 1; j < dcIds.length; j += 1) {
        addEdge(dcIds[i], dcIds[j], 'Replication', 'replication');
        addEdge(dcIds[j], dcIds[i], 'Replication', 'replication');
      }
    }
  }

  // 5. Active LSASS logon sessions -> Computer --HasSession--> User
  for (const session of lsassSessions) {
    if (session.state !== 'Active' || session.logonId === '0x3e7' || session.principalSid === 'S-1-5-18') {
      continue;
    }
    const compNode = nodes.find(n => n.kind === 'Computer' && n.machineId === session.machineId);
    if (!compNode) continue;
    const userNodeId =
      nodeIdBySid.get(session.principalSid) ||
      nodes.find(
        n =>
          n.kind === 'User' &&
          String(n.properties.sAMAccountName || n.label).toLowerCase() === session.username.toLowerCase()
      )?.id;
    if (userNodeId) {
      addEdge(compNode.id, userNodeId, 'HasSession', 'session');
    }
  }

  return {
    domainName,
    isPreviewFallback: false,
    nodes,
    edges
  };
}

function buildPreviewGraph(machines: MachineRecord[], fallbackDomain: string): BhGraph {
  const nodes: BhNode[] = [
    {
      id: 'preview-domain',
      kind: 'Domain',
      label: fallbackDomain,
      sublabel: 'Domain (not promoted yet)',
      highValue: true,
      riskFlags: [],
      properties: { status: 'Not yet promoted', domain: fallbackDomain }
    },
    {
      id: 'preview-da',
      kind: 'Group',
      label: 'Domain Admins',
      sublabel: 'Group',
      highValue: true,
      riskFlags: [],
      properties: { highValue: true }
    },
    {
      id: 'preview-admin',
      kind: 'User',
      label: 'Administrator',
      sublabel: 'User',
      highValue: false,
      riskFlags: [],
      properties: { enabled: true }
    }
  ];

  const edges: BhEdge[] = [
    { id: 'pe-1', source: 'preview-admin', target: 'preview-da', kind: 'MemberOf', category: 'membership' },
    { id: 'pe-2', source: 'preview-domain', target: 'preview-admin', kind: 'Contains', category: 'structure' },
    { id: 'pe-3', source: 'preview-domain', target: 'preview-da', kind: 'Contains', category: 'structure' }
  ];

  machines.forEach((m, idx) => {
    const id = `preview-machine-${m.id}`;
    nodes.push({
      id,
      kind: 'Computer',
      label: m.displayName,
      sublabel: m.kind === 'windows-workstation' ? 'Workstation' : m.kind === 'linux-host' ? 'Linux Host' : 'Server',
      highValue: false,
      machineId: m.id,
      powerState: m.powerState,
      riskFlags: [],
      properties: { kind: m.kind, osProfile: m.osProfileId, powerState: m.powerState }
    });
    edges.push(
      { id: `pe-c-${idx}`, source: 'preview-domain', target: id, kind: 'Contains', category: 'structure' },
      { id: `pe-a-${idx}`, source: 'preview-da', target: id, kind: 'AdminTo', category: 'acl' }
    );
  });

  return {
    domainName: fallbackDomain,
    isPreviewFallback: true,
    nodes,
    edges
  };
}

/**
 * Exports a BloodHound OpenGraph-compatible JSON object that can be downloaded
 * or imported into external BloodHound / Z-Hound tooling.
 */
export function exportToOpenGraphJson(graph: BhGraph): Record<string, unknown> {
  return {
    metadata: {
      source_kind: 'WinLab',
      domain: graph.domainName,
      exportedAt: new Date().toISOString(),
      version: '1.0'
    },
    graph: {
      nodes: graph.nodes.map(n => ({
        id: n.sid || n.id,
        kinds: [n.kind],
        properties: {
          name: n.label,
          ...n.properties,
          highvalue: n.highValue,
          riskFlags: n.riskFlags
        }
      })),
      edges: graph.edges.map(e => ({
        kind: e.kind,
        start: { value: e.source, match_by: 'id' },
        end: { value: e.target, match_by: 'id' },
        properties: { category: e.category }
      }))
    }
  };
}
