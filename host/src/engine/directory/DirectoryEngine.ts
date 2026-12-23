import type {
  AccessControlEntry,
  DirectoryAttributeValue,
  DirectoryEvent,
  DirectoryObjectRecord,
  DirectoryPartitionState,
  DirectoryReplicaState,
  DirectoryDnsZoneState,
  DnsResourceRecord,
  DomainControllerState,
  DomainState,
  ForestState,
  LabRecord,
  MachineCapabilitySnapshot,
  SecretRef,
  SecurityDescriptor,
  SysvolReplicaState
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { MachineTrustPair, MachineTrustReference } from '../../storage/MachineTrustVault';
import { SecretVault } from '../../storage/SecretVault';
import { DirectoryEngineRequestSchema, type DirectoryEngineRequest } from './schemas';
import type { DirectoryAuthContext } from './DirectoryAuthenticationEngine';
import { DirectoryAccessMask, DirectoryPasswordRight, evaluateDirectoryAccess, mapGenericRights } from './access-check';
import {
  DIRECTORY_ATTRIBUTE_CATALOG,
  DIRECTORY_CLASS_CATALOG,
  DIRECTORY_SCHEMA_CLASS_GUIDS,
  DIRECTORY_MEMBERSHIP_READ_GUIDS,
  DIRECTORY_LINKED_ATTRIBUTE_SCHEMA,
  type DirectoryObjectClassName
} from './schema-catalog';
import { isDirectoryAuthContextCurrent } from './session-validation';
import { decodeRegistryPolicyBase64, mergeRegistryPolicyEntries } from './RegistryPolicyFile';
import { decodeSecurityTemplateBase64, mergeSecurityTemplateEntries } from './SecurityTemplateFile';
import { canonicalizeDnsName } from '../protocol/DnsWire';

export type DirectoryEngineErrorCode =
  | 'DIRECTORY_INVALID_REQUEST'
  | 'DIRECTORY_MACHINE_NOT_FOUND'
  | 'DIRECTORY_MACHINE_NOT_READY'
  | 'DIRECTORY_CAPABILITY_UNAVAILABLE'
  | 'DIRECTORY_RUNTIME_MISMATCH'
  | 'DIRECTORY_ADDS_ROLE_NOT_INSTALLED'
  | 'DIRECTORY_NETWORK_NOT_READY'
  | 'DIRECTORY_DSRM_SECRET_FAILED'
  | 'DIRECTORY_FOREST_EXISTS'
  | 'DIRECTORY_NOT_FOUND'
  | 'DIRECTORY_INVALID_DN'
  | 'DIRECTORY_FILTER_INVALID'
  | 'DIRECTORY_INVALID_DOMAIN_NAME'
  | 'DIRECTORY_INVALID_NETBIOS_NAME'
  | 'DIRECTORY_DC_NOT_FOUND'
  | 'DIRECTORY_DC_ALREADY_EXISTS'
  | 'DIRECTORY_DC_SOURCE_UNAVAILABLE'
  | 'DIRECTORY_DOMAIN_MEMBERSHIP_REQUIRED'
  | 'DIRECTORY_DC_ACCOUNT_MISMATCH'
  | 'DIRECTORY_SITE_NOT_FOUND'
  | 'DIRECTORY_DNS_NOT_CONFIGURED'
  | 'DIRECTORY_NTDS_NOT_RUNNING'
  | 'DIRECTORY_DNS_NOT_READY'
  | 'DIRECTORY_DNS_ZONE_CONFLICT'
  | 'DIRECTORY_NOT_AUTHORIZED'
  | 'DIRECTORY_PERSISTENCE_FAILED'
  | 'DIRECTORY_NOT_SUPPORTED'
  | 'DIRECTORY_REVISION_CONFLICT'
  | 'DIRECTORY_SCHEMA_VIOLATION'
  | 'DIRECTORY_OBJECT_EXISTS'
  | 'DIRECTORY_SAM_EXISTS'
  | 'DIRECTORY_UPN_EXISTS'
  | 'DIRECTORY_REPLICA_UNAVAILABLE'
  | 'DIRECTORY_PARTITION_NOT_FOUND'
  | 'DIRECTORY_RID_POOL_EXHAUSTED'
  | 'DIRECTORY_OBJECT_PROTECTED';

export interface DirectoryEngineError {
  code: DirectoryEngineErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export type DirectoryEngineResult<T> =
  | { ok: true; result: T; directoryRevision: number }
  | { ok: false; error: DirectoryEngineError };

function failure(code: DirectoryEngineErrorCode, message: string, details?: Record<string, unknown>): DirectoryEngineResult<never> {
  return { ok: false, error: { code, message, details } };
}

function makeId(prefix: string): string {
  return prefix + '-' + crypto.randomUUID();
}

function stringValue(value: string) {
  return [{ type: 'string' as const, value }];
}

function integerValue(value: number) {
  return [{ type: 'integer' as const, value }];
}

const REGISTRY_CSE_GUID = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}';
// MS-GPREG defines both D02B1F7x and 0F6B957x assignments. The latter
// are the older Administrative Plug-in assignment (Windows 2000 through Vista).
const REGISTRY_TOOL_GUID: Record<'user' | 'computer', string> = {
  user: '{D02B1F73-3407-48AE-BA88-E8213C6761F1}',
  computer: '{D02B1F72-3407-48AE-BA88-E8213C6761F1}'
};
const REGISTRY_LEGACY_TOOL_GUID: Record<'user' | 'computer', string> = {
  user: '{0F6B957E-509E-11D1-A7CC-0000F87571E3}',
  computer: '{0F6B957D-509E-11D1-A7CC-0000F87571E3}'
};
function parseGpoExtensionNames(value: string): Array<{ cse: string; tool: string }> | null {
  const pairs: Array<{ cse: string; tool: string }> = [];
  const guid = '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})';
  const pairPattern = new RegExp('^\\[\\{' + guid + '\\}\\{' + guid + '\\}\\]');
  let offset = 0;
  while (offset < value.length) {
    const match = pairPattern.exec(value.slice(offset));
    if (!match) return null;
    pairs.push({ cse: '{' + match[1].toUpperCase() + '}', tool: '{' + match[2].toUpperCase() + '}' });
    offset += match[0].length;
  }
  const unique = new Map(pairs.map(pair => [pair.cse + pair.tool, pair]));
  const compareGuid = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
  return [...unique.values()].sort((a, b) =>
    compareGuid(a.cse + a.tool, b.cse + b.tool));
}

function updateGpoExtensionNames(
  gpo: DirectoryObjectRecord,
  attributeName: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames',
  category: 'user' | 'computer',
  enabled: boolean
): { ok: true; changed: boolean } | { ok: false } {
  const current = gpo.attributes[attributeName];
  if (current && (current.length !== 1 || current[0].type !== 'string')) return { ok: false };
  const pairs = parseGpoExtensionNames(current?.[0]?.type === 'string' ? current[0].value : '');
  if (!pairs) return { ok: false };
  const tool = REGISTRY_TOOL_GUID[category];
  const supportedTools = [tool, REGISTRY_LEGACY_TOOL_GUID[category]];
  const currentRegistryPairs = pairs.filter(pair =>
    pair.cse === REGISTRY_CSE_GUID && supportedTools.includes(pair.tool));
  const alreadyCurrent = currentRegistryPairs.length === 1 && currentRegistryPairs[0].tool === tool;
  if ((enabled && alreadyCurrent) || (!enabled && currentRegistryPairs.length === 0)) {
    return { ok: true, changed: false };
  }
  const retained = pairs.filter(pair =>
    !(pair.cse === REGISTRY_CSE_GUID && supportedTools.includes(pair.tool)));
  const next = enabled
    ? [...retained, { cse: REGISTRY_CSE_GUID, tool }].sort((a, b) => {
      const left = a.cse + a.tool;
      const right = b.cse + b.tool;
      return left < right ? -1 : left > right ? 1 : 0;
    })
    : retained;
  const serialized = next.map(pair => '[' + pair.cse + pair.tool + ']').join('');
  if (serialized) gpo.attributes[attributeName] = stringValue(serialized);
  else delete gpo.attributes[attributeName];
  return { ok: true, changed: true };
}

function escapeRdnValue(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/,/g, '\\,')
    .replace(/\+/g, '\\+')
    .replace(/"/g, '\\"')
    .replace(/</g, '\\<')
    .replace(/>/g, '\\>')
    .replace(/;/g, '\\;')
    .replace(/=/g, '\\=')
    .replace(/^ /, '\\ ')
    .replace(/ $/, '\\ ')
    .replace(/^#/, '\\#');
}

function normalizeDomainDnsName(value: string): string | null {
  const name = value.trim().replace(/\.$/, '').toLowerCase();
  const labels = name.split('.');
  if (labels.length < 2 || name.length > 253) return null;
  if (labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  return name;
}

function normalizeNetbiosName(value: string): string | null {
  const name = value.trim().toUpperCase();
  return /^[A-Z0-9](?:[A-Z0-9-]{0,13}[A-Z0-9])?$/.test(name) ? name : null;
}

function createDomainSid(): string {
  const values = crypto.getRandomValues(new Uint32Array(3));
  return 'S-1-5-21-' + values[0] + '-' + values[1] + '-' + values[2];
}

function encodeBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function decodeBase64Bytes(value: string): Uint8Array | null {
  try {
    const binary = atob(value);
    let canonical = '';
    for (let index = 0; index < binary.length; index += 1) canonical += String.fromCharCode(binary.charCodeAt(index));
    if (btoa(canonical) !== value) return null;
    return Uint8Array.from(binary, character => character.charCodeAt(0));
  } catch {
    return null;
  }
}

function isValidRegistryPolicyFile(bytes: Uint8Array): boolean {
  if (bytes.length < 8 || bytes[0] !== 0x50 || bytes[1] !== 0x52
    || bytes[2] !== 0x65 || bytes[3] !== 0x67) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(4, true) !== 1) return false;
  const allowedTypes = new Set([1, 2, 3, 4, 5, 7, 11]);
  let offset = 8;
  const expectWide = (character: string) => {
    if (offset + 2 > bytes.length || bytes[offset] !== character.charCodeAt(0) || bytes[offset + 1] !== 0) return false;
    offset += 2;
    return true;
  };
  const readIdentifier = (kind: 'key' | 'value'): string | null => {
    let value = '';
    while (offset + 1 < bytes.length) {
      const code = bytes[offset] | (bytes[offset + 1] << 8);
      offset += 2;
      if (code === 0) return value;
      const valid = kind === 'key'
        ? (code >= 0x20 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e) || code === 0x5c
        : code >= 0x20 && code <= 0x7e;
      if (!valid) return null;
      value += String.fromCharCode(code);
      if (kind === 'value' && value.length > 259) return null;
    }
    return null;
  };
  while (offset < bytes.length) {
    if (!expectWide('[')) return false;
    const key = readIdentifier('key');
    if (!key || key.split('\\').some(segment => !segment
      || [...segment].some(character => {
        const code = character.charCodeAt(0);
        return !((code >= 0x20 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e));
      }))
      || /^(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)(\\|$)/i.test(key)) return false;
    if (!expectWide(';')) return false;
    const value = readIdentifier('value');
    if (!value || value.length > 259) return false;
    if (!expectWide(';') || offset + 4 > bytes.length) return false;
    const type = view.getUint32(offset, true);
    offset += 4;
    if (!allowedTypes.has(type) || !expectWide(';') || offset + 4 > bytes.length) return false;
    const size = view.getUint32(offset, true);
    offset += 4;
    if (size > 0xffff || !expectWide(';') || offset + size > bytes.length) return false;
    const dataStart = offset;
    offset += size;
    const dataLength = size;
    if ((type === 1 || type === 2) && (dataLength < 2 || dataLength % 2
      || bytes[offset - 2] !== 0 || bytes[offset - 1] !== 0)) return false;
    if (type === 1 || type === 2) {
      for (let index = dataStart; index < offset - 2; index += 2) {
        if (bytes[index] === 0 && bytes[index + 1] === 0) return false;
      }
    }
    if ((type === 4 || type === 5) && dataLength !== 4) return false;
    if (type === 7 && (dataLength < 4 || dataLength % 2
      || bytes[offset - 4] !== 0 || bytes[offset - 3] !== 0
      || bytes[offset - 2] !== 0 || bytes[offset - 1] !== 0)) return false;
    if (type === 7 && dataLength > 4) {
      if (bytes[dataStart] === 0 && bytes[dataStart + 1] === 0) return false;
      for (let index = dataStart; index < offset - 4; index += 2) {
        if (bytes[index] === 0 && bytes[index + 1] === 0
          && bytes[index + 2] === 0 && bytes[index + 3] === 0) return false;
      }
    }
    if (type === 11 && dataLength !== 8) return false;
    if (dataStart + dataLength !== offset || !expectWide(']')) return false;
  }
  return offset === bytes.length;
}

function decodeBase64Utf8(value: string): string | null {
  const bytes = decodeBase64Bytes(value);
  if (!bytes) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function defaultDacl(domainSid: string): AccessControlEntry[] {
  const full = 0x000f01ff;
  const read = 0x00020094;
  const inherited = ['container-inherit', 'object-inherit'] as Array<'container-inherit' | 'object-inherit'>;
  return [
    { aceType: 'allow', trusteeSid: 'S-1-5-18', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: domainSid + '-512', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: 'S-1-5-11', accessMask: read, inheritanceFlags: inherited, propagationFlags: [], inherited: false }
  ];
}

function addDefaultGpoApplyAce(replica: DirectoryReplicaState, gpo: DirectoryObjectRecord): void {
  const descriptor = gpo.securityDescriptorId
    ? replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
  if (!descriptor) throw new Error('A Group Policy Object has no Security Descriptor.');
  const applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939';
  if (!descriptor.dacl.some(ace => ace.aceType === 'allow'
    && ace.trusteeSid.toUpperCase() === 'S-1-5-11'
    && ace.objectTypeGuid?.replace(/^\\{|\\}$/g, '').toLowerCase() === applyGuid)) {
    descriptor.dacl.push({
      aceType: 'allow',
      trusteeSid: 'S-1-5-11',
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    descriptor.revision += 1;
  }
}

function addObject(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  objectClasses: string[],
  rdnAttribute: string,
  rdnValue: string,
  parent: DirectoryObjectRecord | null,
  attributes: DirectoryObjectRecord['attributes'] = {},
  options: { rootDn?: string; objectGuid?: string; objectSid?: string; ownerSid?: string; groupSid?: string } = {}
): DirectoryObjectRecord {
  const objectId = makeId('directory-object');
  const descriptorId = makeId('security-descriptor');
  const descriptor: SecurityDescriptor = {
    id: descriptorId,
    revision: 1,
    ownerSid: options.ownerSid || domainSid + '-512',
    groupSid: options.groupSid || domainSid + '-512',
    controlFlags: ['DACL_PRESENT', 'SACL_PRESENT'],
    dacl: [
      ...defaultDacl(domainSid),
      ...(objectClasses.includes('user') && !objectClasses.includes('computer') ? [{
        aceType: 'allow' as const, trusteeSid: 'S-1-5-10', accessMask: DirectoryAccessMask.ControlAccess,
        objectTypeGuid: DirectoryPasswordRight.Change,
        inheritanceFlags: [], propagationFlags: [], inherited: false
      }] : [])
    ],
    sacl: []
  };
  replica.securityDescriptors[descriptorId] = descriptor;

  const distinguishedName = options.rootDn
    || (rdnAttribute + '=' + escapeRdnValue(rdnValue) + (parent ? ',' + parent.distinguishedName : ''));
  const usn = ++usnAllocator.value;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;

  const object: DirectoryObjectRecord = {
    id: objectId,
    objectGuid: options.objectGuid || crypto.randomUUID(),
    ...(options.objectSid ? { objectSid: options.objectSid } : {}),
    partitionId,
    objectClasses,
    rdnAttribute,
    rdnValue,
    namingContextRoot: !parent,
    distinguishedName,
    ...(parent ? { parentId: parent.id } : {}),
    attributes,
    securityDescriptorId: descriptorId,
    lifecycle: 'live',
    createdAt: now,
    modifiedAt: now,
    usnCreated: usn,
    usnChanged: usn
  };
  replica.objects[objectId] = object;
  for (const attributeName of Object.keys(attributes)) {
    replica.attributeReplicationMetadata[objectId + ':' + attributeName.toLowerCase()] = {
      objectId,
      attributeName,
      version: 1,
      originatingChangeTime: now,
      originatingInvocationId: replica.invocationId,
      originatingUsn: usn,
      localUsn: usn
    };
  }
  return object;
}

function addLinkedValue(
  replica: DirectoryReplicaState,
  partitionId: string,
  invocationId: string,
  usnAllocator: { value: number },
  sourceObjectId: string,
  targetObjectId: string,
  kind: 'member' | 'gpo-link',
  options: { order?: number; flags?: number } = {}
): void {
  const id = makeId('directory-link');
  const usn = ++usnAllocator.value;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  replica.linkedValues[id] = {
    id,
    partitionId,
    sourceObjectId,
    targetObjectId,
    kind,
    ...(kind === 'gpo-link' ? { order: options.order || 1, options: options.flags ?? 0 } : {}),
    version: 1,
    originatingInvocationId: invocationId,
    originatingUsn: usn
  };
}

function createReplica(
  id: string,
  partitionId: string,
  domainControllerId: string,
  invocationId: string
): DirectoryReplicaState {
  return {
    id,
    partitionId,
    domainControllerId,
    mode: 'writable',
    objects: {},
    securityDescriptors: {},
    linkedValues: {},
    invocationId,
    highestCommittedUsn: 0,
    upToDatenessVector: {},
    attributeReplicationMetadata: {},
    revision: 0
  };
}

function appendDirectoryEvent(
  lab: LabRecord,
  callerMachineId: string,
  correlationId: string,
  now: number,
  type: string,
  payload: Record<string, unknown>,
  domainControllerId?: string
): DirectoryEvent {
  const sequence = lab.runtimeState.directoryEventSequence + 1;
  lab.runtimeState.directoryEventSequence = sequence;
  const event: DirectoryEvent = {
    id: makeId('directory-event'),
    labId: lab.metadata.id,
    ...(domainControllerId ? { domainControllerId } : {}),
    correlationId,
    sequence,
    simulatedAt: now,
    recordedAt: now,
    type,
    payload: { callerMachineId, ...payload }
  };
  lab.runtimeState.directoryEvents.push(event);
  if (lab.runtimeState.directoryEvents.length > 2000) lab.runtimeState.directoryEvents.shift();
  return event;
}

// Compare DNS resource records semantically, not by JSON property insertion
// order (the persistence schema reconstructs both record and RDATA objects).
// Retain the stable IDs of unchanged records when a DC is re-registered.
function directoryDnsRecordKey(record: DnsResourceRecord): string {
  return JSON.stringify([record.ownerName, record.type, record.ttl,
    Object.entries(record.data).sort(([a], [b]) => a.localeCompare(b))]);
}

// First-DC registration is a system-owned provisioning operation. Callers
// cannot supply records, partition IDs, hostnames, addresses or trustee SIDs.
// DNS records are typed replica payloads, not serialized LDAP dnsRecord
// octet strings. The application NC, MicrosoftDNS container and dnsZone
// object provide stable directory identities and ownership.
function registerDirectoryDns(
  lab: LabRecord, callerMachineId: string, runtimeId: string, dcId: string,
  expectedRevision: number, now: number, correlationId: string
): { value: DirectoryEngineResult<unknown>; changed: boolean } {
  const reject = (code: DirectoryEngineErrorCode, message: string) => ({ value: failure(code, message), changed: false });
  if (lab.runtimeState.directoryRevision !== expectedRevision) return reject('DIRECTORY_REVISION_CONFLICT', 'The Directory changed before DNS registration.');
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { value: { ok: false, error: preflight }, changed: false };
  const dc = lab.runtimeState.domainControllers[dcId];
  if (!dc || dc.machineId !== callerMachineId) return reject('DIRECTORY_NOT_AUTHORIZED', 'Only the owning Domain Controller may register its DNS records.');
  if (dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running') return reject('DIRECTORY_NTDS_NOT_RUNNING', 'Activate NTDS before DNS registration.');
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (facts.windowsServices.NTDS !== 'running' || facts.windowsServices.Netlogon !== 'running'
    || facts.windowsServices.Kdc !== 'running' || !facts.installedRoles.includes('DNS') || facts.windowsServices.DNS !== 'running') {
    return reject('DIRECTORY_DNS_NOT_READY', 'Registration requires AD DS, Netlogon, Kdc and the DNS Server role/service.');
  }
  const domain = lab.runtimeState.domains[dc.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  if (!domain || !forest || forest.rootDomainId !== domain.id || Object.keys(lab.runtimeState.domainControllers).length !== 1) {
    return reject('DIRECTORY_NOT_SUPPORTED', 'Only the first DC in a single root Domain is supported for DNS registration.');
  }
  const config = Object.values(lab.runtimeState.directoryReplicas).find(r => r.domainControllerId === dc.id && r.partitionId === forest.configurationPartitionId);
  const server = config?.objects[dc.serverObjectId];
  const settings = config?.objects[dc.ntdsSettingsObjectId];
  const site = dc.siteId ? config?.objects[dc.siteId] : undefined;
  const domainPartition = lab.runtimeState.directoryPartitions[domain.namingContextPartitionId];
  if (!config || !server || !settings || !site || !domainPartition || [server, settings, site].some(o => o.lifecycle !== 'live')) {
    return reject('DIRECTORY_DNS_NOT_READY', 'The DC configuration, site or Domain Naming Context is unavailable.');
  }
  const service = Object.values(lab.runtimeState.services).find(s => s.hostMachineId === callerMachineId && s.serviceType === 'dns');
  if (!service || service.serviceType !== 'dns' || service.status !== 'running') {
    return reject('DIRECTORY_DNS_NOT_READY', 'Synchronize the running DNS Service Instance before registration.');
  }
  const network = lab.runtimeState.machineNetworks[callerMachineId];
  const endpoints = service.bindings.flatMap(binding => {
    if (binding.port !== 53 || binding.transport !== 'udp') return [];
    const nic = network?.interfaces[binding.interfaceId];
    if (!nic || nic.adminState !== 'up' || lab.blueprint.networkInterfaces[binding.interfaceId]?.machineId !== callerMachineId) return [];
    return nic.addresses.filter(a => a.origin === 'static' && (!binding.address || binding.address === a.address))
      .map(a => ({ interfaceId: binding.interfaceId, address: a.address }));
  }).sort((a, b) => a.interfaceId.localeCompare(b.interfaceId) || a.address.localeCompare(b.address));
  const addresses = [...new Set(endpoints.map(e => e.address))];
  if (!addresses.length) return reject('DIRECTORY_DNS_NOT_READY', 'The DNS Service needs a binding on an active NIC with a static IPv4 address.');
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(server.rdnValue)
    || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(site.rdnValue)) {
    return reject('DIRECTORY_DNS_NOT_READY', 'The DC and Site must have valid DNS labels.');
  }
  // Check the canonical DNS identity against the actual machine name. DC
  // rename reconciliation is a separate feature, not a silent alias.
  if (server.rdnValue.toLowerCase() !== lab.blueprint.machines[callerMachineId].displayName.toLowerCase()) {
    return reject('DIRECTORY_NOT_SUPPORTED', 'Domain Controller rename reconciliation is not implemented.');
  }
  const dnsName = domain.dnsName.toLowerCase();
  const hostname = server.rdnValue.toLowerCase();
  const siteName = site.rdnValue.toLowerCase();
  const fqdn = hostname + '.' + dnsName + '.';
  const msdcs = '_msdcs.' + dnsName;
  const domainDns = 'DC=DomainDnsZones,' + domainPartition.namingContextDn;
  const forestDns = 'DC=ForestDnsZones,' + domainPartition.namingContextDn;

  // Construct the desired record set independently from persisted state.
  // Stable record IDs within a zone are assigned at commit.
  const records = (forestScope: boolean): DnsResourceRecord[] => {
    const zoneName = forestScope ? msdcs : dnsName;
    const output: DnsResourceRecord[] = [
      { id: '', ownerName: '@', ttl: 3600, type: 'SOA', data: { primaryServer: fqdn,
        responsibleParty: 'hostmaster.' + dnsName + '.', refresh: 900, retry: 600, expire: 86400, minimum: 3600 } },
      { id: '', ownerName: '@', ttl: 3600, type: 'NS', data: { target: fqdn } }
    ];
    const a = (ownerName: string) => { for (const address of addresses) output.push({ id: '', ownerName, ttl: 600, type: 'A', data: { address } }); };
    const srv = (ownerName: string, port: number) => output.push({
      id: '', ownerName, ttl: 600, type: 'SRV', data: { target: fqdn, port, priority: 0, weight: 100 }
    });
    if (!forestScope) {
      a('@'); a(hostname);
      output.push({ id: '', ownerName: '_msdcs', ttl: 3600, type: 'NS', data: { target: fqdn } });
      srv('_ldap._tcp', 389);
      srv('_ldap._tcp.' + siteName + '._sites', 389);
      srv('_kerberos._tcp', 88); srv('_kerberos._udp', 88);
      srv('_kerberos._tcp.' + siteName + '._sites', 88);
      srv('_kpasswd._tcp', 464); srv('_kpasswd._udp', 464);
      if (dc.isGlobalCatalog) srv('_gc._tcp', 3268);
      if (dc.isGlobalCatalog) srv('_gc._tcp.' + siteName + '._sites', 3268);
    } else {
      srv('_ldap._tcp.dc', 389); srv('_ldap._tcp.' + siteName + '._sites.dc', 389);
      srv('_kerberos._tcp.dc', 88); srv('_kerberos._tcp.' + siteName + '._sites.dc', 88);
      srv('_ldap._tcp.pdc', 389);
      srv('_ldap._tcp.' + domain.domainGuid.toLowerCase() + '.domains', 389);
      if (dc.isGlobalCatalog) {
        a('gc'); srv('_ldap._tcp.gc', 3268); srv('_ldap._tcp.' + siteName + '._sites.gc', 3268);
      }
      output.push({ id: '', ownerName: settings.objectGuid.toLowerCase(), ttl: 600, type: 'CNAME', data: { target: fqdn } });
    }
    // Verify every generated FQDN before any state mutation.
    canonicalizeDnsName(zoneName);
    canonicalizeDnsName(fqdn);
    canonicalizeDnsName('hostmaster.' + dnsName);
    for (const record of output) canonicalizeDnsName(record.ownerName === '@' ? zoneName : record.ownerName + '.' + zoneName);
    return output;
  };

  const specs = [
    { scope: 'domain' as const, name: dnsName, nc: domainDns, label: 'DomainDnsZones' },
    { scope: 'forest' as const, name: msdcs, nc: forestDns, label: 'ForestDnsZones' }
  ];
  const plans: Array<{
    spec: typeof specs[number]; partition?: DirectoryPartitionState; replica?: DirectoryReplicaState;
    existing?: DirectoryDnsZoneState; desired: DnsResourceRecord[]
  }> = [];
  for (const spec of specs) {
    if (Object.values(service.runtimeData.zones).some(z => z.name.toLowerCase().replace(/\.$/, '') === spec.name)) {
      return reject('DIRECTORY_DNS_ZONE_CONFLICT', 'A file-backed zone already uses ' + spec.name + '. Automatic conversion is not supported.');
    }
    const partition = Object.values(lab.runtimeState.directoryPartitions).find(p => p.namingContextDn.toLowerCase() === spec.nc.toLowerCase());
    const replica = partition && Object.values(lab.runtimeState.directoryReplicas).find(r => r.partitionId === partition.id && r.domainControllerId === dc.id);
    const existing = replica && Object.values(replica.dnsZones || {}).find(z => z.name.toLowerCase().replace(/\.$/, '') === spec.name);
    if (partition && (partition.kind !== 'application' || partition.forestId !== forest.id
      || partition.domainId !== (spec.scope === 'domain' ? domain.id : undefined)
      || !replica || replica.mode !== 'writable' || !existing || existing.replicationScope !== spec.scope)) {
      return reject('DIRECTORY_DNS_ZONE_CONFLICT', 'An existing DNS Application Partition does not match the managed zone.');
    }
    let desired: DnsResourceRecord[];
    try { desired = records(spec.scope === 'forest'); }
    catch { return reject('DIRECTORY_DNS_NOT_READY', 'A generated DNS record exceeds the supported DNS name limits.'); }
    plans.push({ spec, partition, replica, existing, desired });
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas).filter(r => r.domainControllerId === dc.id).map(r => r.highestCommittedUsn)) };
  let changed = false;
  const zones: DirectoryDnsZoneState[] = [];
  for (const plan of plans) {
    const { spec, desired } = plan;
    let replica = plan.replica;
    let zone = plan.existing;
    if (!replica || !zone) {
      const partitionId = makeId('partition-dns');
      replica = createReplica(makeId('directory-replica'), partitionId, dc.id, config.invocationId);
      const root = addObject(replica, partitionId, domain.domainSid, now, allocator, ['top', 'domainDNS'], 'DC', spec.label, null,
        { name: stringValue(spec.label) }, { rootDn: spec.nc });
      const container = addObject(replica, partitionId, domain.domainSid, now, allocator, ['top', 'container'], 'CN', 'MicrosoftDNS', root, {});
      const zoneObject = addObject(replica, partitionId, domain.domainSid, now, allocator, ['top', 'dnsZone'], 'DC', spec.name, container, {});
      lab.runtimeState.directoryPartitions[partitionId] = {
        id: partitionId, forestId: forest.id, kind: 'application', namingContextDn: spec.nc, rootObjectId: root.id,
        ...(spec.scope === 'domain' ? { domainId: domain.id } : {})
      };
      lab.runtimeState.directoryReplicas[replica.id] = replica;
      zone = {
        id: zoneObject.id, name: spec.name + '.', kind: 'primary', storage: 'directory',
        partitionId, replicationScope: spec.scope, paused: false, serial: 1,
        records: desired.map(record => ({ ...record, id: makeId('dns-record') }))
      };
      replica.dnsZones = { [zone.id]: zone };
      changed = true;
    } else {
      const previous = new Map(zone.records.map(record => [directoryDnsRecordKey(record), record]));
      const next = desired.map(record => previous.get(directoryDnsRecordKey(record))
        || { ...record, id: makeId('dns-record') });
      const unchanged = next.length === zone.records.length
        && next.every(record => previous.has(directoryDnsRecordKey(record)));
      if (!unchanged) {
        zone.records = next;
        zone.serial = zone.serial === 0xffffffff ? 1 : zone.serial + 1;
        const object = replica.objects[zone.id];
        object.usnChanged = ++allocator.value;
        object.modifiedAt = now;
        replica.revision += 1;
        changed = true;
      }
    }
    zones.push(zone);
  }
  if (changed) {
    synchronizeDirectoryUsn(lab, dc.id, allocator);
    lab.runtimeState.directoryRevision += 1;
    lab.metadata.runtimeRevision += 1;
    appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dns.registered', {
      domainControllerId: dc.id, zoneIds: zones.map(zone => zone.id), addresses, fqdn
    }, dc.id);
  }
  return { changed, value: { ok: true, result: {
    zones: zones.map(({ records: list, ...zone }) => ({ ...zone, recordCount: list.length })),
    fqdn, endpoints, domainDnsName: dnsName
  }, directoryRevision: lab.runtimeState.directoryRevision } };
}

function addGroup(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  parent: DirectoryObjectRecord,
  name: string,
  rid: number,
  scope: 'global' | 'universal' | 'domain-local'
): DirectoryObjectRecord {
  const groupType = scope === 'global' ? -2147483646 : scope === 'universal' ? -2147483640 : -2147483644;
  return addObject(replica, partitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', name, parent, {
    sAMAccountName: stringValue(name),
    groupType: integerValue(groupType),
    description: stringValue(name)
  }, { objectSid: domainSid + '-' + rid });
}

function addUser(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  parent: DirectoryObjectRecord,
  name: string,
  rid: number,
  userAccountControl: number,
  primaryGroupId: number
): DirectoryObjectRecord {
  return addObject(replica, partitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user'], 'CN', name, parent, {
    sAMAccountName: stringValue(name),
    displayName: stringValue(name),
    userAccountControl: integerValue(userAccountControl),
    primaryGroupID: integerValue(primaryGroupId)
  }, { objectSid: domainSid + '-' + rid });
}

function preflightFailure(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  now: number
): DirectoryEngineError | null {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist in this Lab.' };
  if (machine.kind !== 'windows-server') return { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Forest Bootstrap requires a Windows Server Machine.' };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'The Domain Controller Machine must be running and ready.' };
  }
  const facts: MachineCapabilitySnapshot | undefined = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts) return { code: 'DIRECTORY_CAPABILITY_UNAVAILABLE', message: 'The Host has not received Machine Capability facts from this Runtime.' };
  if (facts.runtimeId !== runtimeId) return { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'Machine Capability facts belong to a different Runtime instance.' };
  if (now - facts.capturedAt > 5 * 60_000) return { code: 'DIRECTORY_CAPABILITY_UNAVAILABLE', message: 'Machine Capability facts are stale; reconnect the Runtime and retry.' };
  if (!facts.installedRoles.includes('AD-Domain-Services')) {
    return { code: 'DIRECTORY_ADDS_ROLE_NOT_INSTALLED', message: 'The Active Directory Domain Services role is not installed on this Machine.' };
  }
  const network = lab.runtimeState.machineNetworks[callerMachineId];
  const hasStaticAddress = network && Object.values(network.interfaces).some(config =>
    config.adminState === 'up' && config.addresses.some(address => address.origin === 'static'));
  if (!hasStaticAddress) return { code: 'DIRECTORY_NETWORK_NOT_READY', message: 'The Domain Controller requires an active NIC with a static IPv4 address.' };
  return null;
}

function isIpv4Address(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every(part =>
    /^\\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

/**
 * Read-only promotion preflight for an additional writable Domain Controller.
 * The target must already be a joined member with a live machine trust channel;
 * this operation does not create a DC object or mutate any replica.
 */
function preflightAdditionalDcJoin(
  lab: LabRecord,
  targetMachineId: string,
  targetRuntimeId: string,
  sourceDcId: string,
  requestedSiteId: string | undefined,
  now: number
): DirectoryEngineResult<unknown> {
  const targetPreflight = preflightFailure(lab, targetMachineId, targetRuntimeId, now);
  if (targetPreflight) return { ok: false, error: targetPreflight };
  if (Object.values(lab.runtimeState.domainControllers).some(dc => dc.machineId === targetMachineId)) {
    return failure('DIRECTORY_DC_ALREADY_EXISTS', 'This Machine is already registered as a Domain Controller.');
  }

  const target = lab.runtimeState.machines[targetMachineId];
  const membership = target?.domainMembership;
  if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
    || membership.machineTrustRef?.endpoint !== 'member') {
    return failure('DIRECTORY_DOMAIN_MEMBERSHIP_REQUIRED',
      'Promoting an additional Domain Controller requires an already joined member with an established machine Secure Channel.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  const sourceDc = lab.runtimeState.domainControllers[sourceDcId];
  if (!domain || !forest || !sourceDc || sourceDc.domainId !== domain.id
    || membership.domainControllerId !== sourceDc.id) {
    return failure('DIRECTORY_DC_NOT_FOUND', 'The selected source Domain Controller does not match the member machine Domain membership.');
  }
  const sourceMachine = lab.runtimeState.machines[sourceDc.machineId];
  const sourceFacts = lab.runtimeState.machineCapabilities[sourceDc.machineId];
  if (!sourceMachine || sourceMachine.powerState !== 'running' || sourceMachine.bootState !== 'ready'
    || sourceDc.promotionState !== 'active' || sourceDc.ntdsServiceState !== 'running'
    || !sourceFacts || now - sourceFacts.capturedAt > 5 * 60_000
    || !sourceFacts.installedRoles.includes('AD-Domain-Services')
    || sourceFacts.windowsServices.NTDS !== 'running'
    || sourceFacts.windowsServices.Netlogon !== 'running'
    || sourceFacts.windowsServices.Kdc !== 'running') {
    return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE',
      'The source Domain Controller must be active, fresh and serving NTDS, Netlogon and KDC.');
  }

  const sourceNetwork = lab.runtimeState.machineNetworks[sourceDc.machineId];
  const sourceAddresses = sourceNetwork ? Object.values(sourceNetwork.interfaces)
    .filter(nic => nic.adminState === 'up')
    .flatMap(nic => nic.addresses
      .filter(address => address.origin === 'static' && isIpv4Address(address.address))
      .map(address => address.address)) : [];
  const sourceIpv4 = [...new Set(sourceAddresses)];
  if (!sourceIpv4.length) {
    return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source Domain Controller has no active static IPv4 address.');
  }

  const targetNetwork = lab.runtimeState.machineNetworks[targetMachineId];
  const targetNics = targetNetwork ? Object.values(targetNetwork.interfaces)
    .filter(nic => nic.adminState === 'up') : [];
  const targetAddresses = [...new Set(targetNics.flatMap(nic => nic.addresses
    .filter(address => address.origin === 'static' && isIpv4Address(address.address))
    .map(address => address.address)))];
  if (!targetAddresses.length) {
    return failure('DIRECTORY_NETWORK_NOT_READY', 'The additional Domain Controller requires an active NIC with a static IPv4 address.');
  }
  const configuredDnsServers = new Set(targetNics.flatMap(nic => nic.dnsServers));
  const selectedDnsServer = sourceIpv4.find(address => configuredDnsServers.has(address));
  if (!selectedDnsServer) {
    return failure('DIRECTORY_DNS_NOT_CONFIGURED',
      'The joined member must use an active source Domain Controller IPv4 address as a DNS resolver before promotion.');
  }

  const domainReplica = Object.values(lab.runtimeState.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id
      && replica.partitionId === domain.namingContextPartitionId && replica.mode === 'writable');
  if (!domainReplica) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source writable Domain Naming Context is unavailable.');
  }
  const account = domainReplica.objects[membership.computerObjectId];
  const accountString = (name: string): string | undefined => {
    const key = Object.keys(account?.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
    const value = key ? account.attributes[key].find(item => item.type === 'string') : undefined;
    return value?.type === 'string' ? value.value : undefined;
  };
  const accountInteger = (name: string): number | undefined => {
    const key = Object.keys(account?.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
    const value = key ? account.attributes[key].find(item => item.type === 'integer') : undefined;
    return value?.type === 'integer' ? value.value : undefined;
  };
  const computerName = membership.computerName?.trim().toUpperCase() || '';
  const fqdn = computerName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  const accountUac = accountInteger('userAccountControl');
  if (!computerName || !/^[A-Z0-9](?:[A-Z0-9-]{0,13}[A-Z0-9])?$/.test(computerName)
    || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')
    || account.objectSid == null || account.id !== membership.computerObjectId
    || accountString('sAMAccountName')?.toLowerCase() !== (computerName + '
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  request: Extract<DirectoryEngineRequest, { operation: 'forest.bootstrap' }>['arguments'],
  dsrmSecretRef: SecretRef,
  now: number,
  correlationId: string
): DirectoryEngineResult<unknown> {
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { ok: false, error: preflight };
  if (Object.keys(lab.runtimeState.forests).length || Object.keys(lab.runtimeState.domains).length || Object.keys(lab.runtimeState.domainControllers).length) {
    return failure('DIRECTORY_FOREST_EXISTS', 'This Lab already contains Forest or Domain Controller state. Multi-Forest bootstrap is not implemented in Directory Engine v1.');
  }

  const domainDnsName = normalizeDomainDnsName(request.domainDnsName);
  if (!domainDnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
  const netbiosName = normalizeNetbiosName(request.netbiosName);
  if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');

  const labels = domainDnsName.split('.');
  const domainDn = labels.map(label => 'DC=' + label).join(',');
  const configurationDn = 'CN=Configuration,' + domainDn;
  const schemaDn = 'CN=Schema,' + configurationDn;
  const forestId = makeId('forest');
  const domainId = makeId('domain');
  const schemaPartitionId = makeId('partition-schema');
  const configurationPartitionId = makeId('partition-configuration');
  const domainPartitionId = makeId('partition-domain');
  const domainControllerId = 'dc-' + callerMachineId;
  const invocationId = crypto.randomUUID();
  const domainSid = createDomainSid();
  const usnAllocator = { value: 0 };
  const functionalLevel = (request.functionalLevel || 'WindowsServer2025') as ForestState['functionalLevel'];

  const schemaReplica = createReplica(makeId('directory-replica'), schemaPartitionId, domainControllerId, invocationId);
  const configurationReplica = createReplica(makeId('directory-replica'), configurationPartitionId, domainControllerId, invocationId);
  const domainReplica = createReplica(makeId('directory-replica'), domainPartitionId, domainControllerId, invocationId);

  const schemaRoot = addObject(schemaReplica, schemaPartitionId, domainSid, now, usnAllocator, ['top', 'dMD'], 'CN', 'Schema', null, {
    name: stringValue('Schema')
  }, { rootDn: schemaDn });
  const configurationRoot = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'configuration'], 'CN', 'Configuration', null, {
    name: stringValue('Configuration')
  }, { rootDn: configurationDn });
  const domainRoot = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'domainDNS'], 'DC', labels[0], null, {
    dc: labels.map(label => ({ type: 'string' as const, value: label })),
    nETBIOSName: stringValue(netbiosName),
    name: stringValue(domainDnsName)
  }, { rootDn: domainDn, objectSid: domainSid });

  const schemaPartition: DirectoryPartitionState = {
    id: schemaPartitionId, forestId, kind: 'schema', namingContextDn: schemaDn, rootObjectId: schemaRoot.id
  };
  const configurationPartition: DirectoryPartitionState = {
    id: configurationPartitionId, forestId, kind: 'configuration', namingContextDn: configurationDn, rootObjectId: configurationRoot.id
  };
  const domainPartition: DirectoryPartitionState = {
    id: domainPartitionId, forestId, kind: 'domain', namingContextDn: domainDn, rootObjectId: domainRoot.id, domainId
  };

  const sites = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Sites', configurationRoot, {});
  const site = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'site'], 'CN', 'Default-First-Site-Name', sites, {
    name: stringValue('Default-First-Site-Name')
  });
  const servers = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Servers', site, {});
  const machineName = lab.blueprint.machines[callerMachineId].displayName.toUpperCase();
  const server = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'server'], 'CN', machineName, servers, {
    name: stringValue(machineName)
  });
  const ntdsSettings = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'nTDSDSA'], 'CN', 'NTDS Settings', server, {
    options: integerValue(0)
  });

  const users = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Users', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Computers', domainRoot, {});
  const domainControllersOu = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'organizationalUnit'], 'OU', 'Domain Controllers', domainRoot, {
    ou: stringValue('Domain Controllers')
  });
  const builtin = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'builtinDomain'], 'CN', 'Builtin', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'ForeignSecurityPrincipals', domainRoot, {});
  const system = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'System', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Managed Service Accounts', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Keys', domainRoot, {});

  const domainAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Admins', 512, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Users', 513, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Guests', 514, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Computers', 515, 'global');
  const domainControllers = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Controllers', 516, 'global');
  const schemaAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Schema Admins', 518, 'universal');
  const enterpriseAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Enterprise Admins', 519, 'universal');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Group Policy Creator Owners', 520, 'global');

  const builtinAdministrators = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Administrators', builtin, {
    sAMAccountName: stringValue('Administrators'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-544' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Users', builtin, {
    sAMAccountName: stringValue('Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-545' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Guests', builtin, {
    sAMAccountName: stringValue('Guests'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-546' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Remote Desktop Users', builtin, {
    sAMAccountName: stringValue('Remote Desktop Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-555' });

  const administrator = addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Administrator', 500, 512, 513);
  // The built-in domain Administrator supports both down-level and UPN logon names.
  administrator.attributes.userPrincipalName = stringValue('Administrator@' + domainDnsName);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Guest', 501, 514, 514);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'krbtgt', 502, 514, 513);

  const computer = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user', 'computer'], 'CN', machineName, domainControllersOu, {
    sAMAccountName: stringValue(machineName + '$'),
    dNSHostName: stringValue(machineName.toLowerCase() + '.' + domainDnsName),
    userAccountControl: integerValue(8192),
    primaryGroupID: integerValue(516),
    servicePrincipalName: [
      { type: 'string', value: 'HOST/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'LDAP/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'GC/' + machineName.toLowerCase() + '.' + domainDnsName }
    ]
  }, { objectSid: domainSid + '-1000' });

  server.attributes.serverReference = stringValue(computer.distinguishedName);

  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, enterpriseAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, schemaAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, domainAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, enterpriseAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllers.id, computer.id, 'member');

  const policies = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Policies', system, {});
  const defaultDomainPolicyGuid = '31b2f340-016d-11d2-945f-00c04fb984f9';
  const defaultDcPolicyGuid = '6ac1786c-016f-11d2-945f-00c04fb984f9';
  const domainPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDomainPolicyGuid.toUpperCase() + '}';
  const dcPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDcPolicyGuid.toUpperCase() + '}';
  const defaultDomainPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDomainPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Policy'),
    gPCFileSysPath: stringValue(domainPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDomainPolicyGuid });
  const defaultDcPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDcPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Controllers Policy'),
    gPCFileSysPath: stringValue(dcPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDcPolicyGuid });
  addDefaultGpoApplyAce(domainReplica, defaultDomainPolicy);
  addDefaultGpoApplyAce(domainReplica, defaultDcPolicy);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainRoot.id, defaultDomainPolicy.id, 'gpo-link', { order: 1, flags: 0 });
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllersOu.id, defaultDcPolicy.id, 'gpo-link', { order: 1, flags: 0 });

  const replicas: DirectoryReplicaState[] = [schemaReplica, configurationReplica, domainReplica];
  for (const replica of replicas) {
    replica.highestCommittedUsn = usnAllocator.value;
    replica.upToDatenessVector[invocationId] = usnAllocator.value;
  }

  const forest: ForestState = {
    id: forestId,
    rootDomainId: domainId,
    schemaPartitionId,
    configurationPartitionId,
    functionalLevel
  };
  const domain: DomainState = {
    id: domainId,
    forestId,
    namingContextPartitionId: domainPartitionId,
    rootObjectId: domainRoot.id,
    domainSid,
    domainGuid: domainRoot.objectGuid,
    dnsName: domainDnsName,
    netbiosName,
    ridAllocation: {
      nextRid: 1001,
      poolStart: 1000,
      poolEnd: 2000,
      ridMasterDcId: domainControllerId
    },
    functionalLevel: functionalLevel as DomainState['functionalLevel']
  };
  const domainController: DomainControllerState = {
    id: domainControllerId,
    machineId: callerMachineId,
    domainId,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    dsrmSecretRef,
    siteId: site.id,
    isGlobalCatalog: true,
    promotionState: 'provisioning',
    ntdsServiceState: 'stopped'
  };
  const sysvol: SysvolReplicaState = {
    domainControllerId,
    files: {
      ['Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      },
      ['Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      }
    },
    version: 0
  };

  lab.runtimeState.forests[forestId] = forest;
  lab.runtimeState.domains[domainId] = domain;
  lab.runtimeState.directoryPartitions[schemaPartitionId] = schemaPartition;
  lab.runtimeState.directoryPartitions[configurationPartitionId] = configurationPartition;
  lab.runtimeState.directoryPartitions[domainPartitionId] = domainPartition;
  lab.runtimeState.directoryReplicas[schemaReplica.id] = schemaReplica;
  lab.runtimeState.directoryReplicas[configurationReplica.id] = configurationReplica;
  lab.runtimeState.directoryReplicas[domainReplica.id] = domainReplica;
  lab.runtimeState.domainControllers[domainControllerId] = domainController;
  lab.runtimeState.sysvolReplicas[domainControllerId] = sysvol;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;

  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.forest.created', {
    forestId,
    domainId,
    domainDnsName,
    netbiosName,
    partitionCount: 3
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.domain.created', {
    domainId,
    namingContextPartitionId: domainPartitionId
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dc.provisioning', {
    domainControllerId,
    machineId: callerMachineId,
    ntdsServiceState: 'stopped'
  }, domainControllerId);

  return {
    ok: true,
    result: {
      forest,
      domain,
      domainController,
      partitions: [schemaPartition, configurationPartition, domainPartition],
      defaultObjectsCreated: Object.keys(schemaReplica.objects).length
        + Object.keys(configurationReplica.objects).length
        + Object.keys(domainReplica.objects).length
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

const DIRECTORY_FILTER_ATTRIBUTES = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

function directoryObjectAttributeValues(object: DirectoryObjectRecord, attribute: string): DirectoryAttributeValue[] {
  const key = attribute.toLowerCase();
  if (key === 'objectguid') return [{ type: 'guid', value: object.objectGuid }];
  if (key === 'objectsid') return object.objectSid ? [{ type: 'sid', value: object.objectSid }] : [];
  if (key === 'objectclass') return object.objectClasses.map(value => ({ type: 'string', value }));
  if (key === 'objectcategory') {
    const structural = getStructuralDirectoryClass(object);
    const category = structural === 'user' ? 'Person'
      : structural === 'computer' ? 'Computer'
      : structural === 'group' ? 'Group'
      : structural === 'organizationalUnit' ? 'Organizational-Unit'
      : structural === 'container' ? 'Container'
      : object.objectClasses.includes('domainDNS') ? 'Domain-DNS' : null;
    if (!category) return [];
    const marker = object.distinguishedName.search(/,DC=/i);
    const domainDn = marker >= 0 ? object.distinguishedName.slice(marker + 1)
      : /^DC=/i.test(object.distinguishedName) ? object.distinguishedName : '';
    if (!domainDn) return [];
    return [{ type: 'string', value: 'CN=' + category + ',CN=Schema,CN=Configuration,' + domainDn }];
  }
  if (key === 'distinguishedname') return [{ type: 'dn', value: object.distinguishedName }];
  if (key === 'cn' && object.rdnAttribute.toLowerCase() === 'cn') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'ou' && object.rdnAttribute.toLowerCase() === 'ou') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'dc' && object.rdnAttribute.toLowerCase() === 'dc') {
    const values = object.attributes.dc;
    return values || [{ type: 'string', value: object.rdnValue }];
  }
  const name = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
  return name ? object.attributes[name] : [];
}

function directoryAttributeValueEquals(left: DirectoryAttributeValue, right: DirectoryAttributeValue): boolean {
  if (left.type !== right.type) return false;
  if (left.type === 'string' && right.type === 'string') return left.value.toLowerCase() === right.value.toLowerCase();
  if (left.type === 'dn' && right.type === 'dn') return left.value.toLowerCase() === right.value.toLowerCase();
  return left.value === right.value;
}

function matchesDirectoryFilter(object: DirectoryObjectRecord, filter: {
  op: 'and' | 'or' | 'not' | 'eq' | 'present' | 'prefix' | 'substring';
  filters?: any[];
  filter?: any;
  attribute?: string;
  value?: any;
  initial?: string;
  any?: string[];
  final?: string;
}): boolean {
  if (filter.op === 'and') return (filter.filters || []).every(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'or') return (filter.filters || []).some(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'not') return !matchesDirectoryFilter(object, filter.filter);
  const values = directoryObjectAttributeValues(object, filter.attribute || '');
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') {
    if ((filter.attribute || '').toLowerCase() === 'objectcategory' && filter.value?.type === 'string') {
      const expected = filter.value.value.toLowerCase();
      return values.some(value => {
        if (value.type !== 'string') return false;
        const actual = value.value.toLowerCase();
        return expected.includes(',') ? actual === expected : actual.startsWith('cn=' + expected + ',');
      });
    }
    return values.some(value => directoryAttributeValueEquals(value, filter.value));
  }
  if (filter.op === 'prefix') {
    return values.some(value => value.type === 'string' && value.value.toLowerCase().startsWith(String(filter.value || '').toLowerCase()));
  }
  if (filter.op === 'substring') {
    const initial = filter.initial?.toLowerCase();
    const final = filter.final?.toLowerCase();
    const any = (filter.any || []).map(part => part.toLowerCase());
    return values.some(value => {
      if (value.type !== 'string') return false;
      const candidate = value.value.toLowerCase();
      if (initial !== undefined && !candidate.startsWith(initial)) return false;
      if (final !== undefined && !candidate.endsWith(final)) return false;
      let cursor = initial?.length || 0;
      for (const part of any) {
        const found = candidate.indexOf(part, cursor);
        if (found < 0) return false;
        cursor = found + part.length;
      }
      return cursor <= candidate.length - (final?.length || 0);
    });
  }
  return false;
}

function parentDistinguishedName(dn: string): string | null {
  let escaped = false;
  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index];
    if (escaped) { escaped = false; continue; }
    if (character === '\\') { escaped = true; continue; }
    if (character === ',') return dn.slice(index + 1);
  }
  return null;
}

function isWithinDistinguishedName(dn: string, baseDn: string): boolean {
  const candidate = dn.toLowerCase();
  const base = baseDn.toLowerCase();
  return candidate === base || candidate.endsWith(',' + base);
}

function objectMatchesSearchScope(object: DirectoryObjectRecord, baseDn: string | undefined, scope: 'base' | 'one-level' | 'subtree'): boolean {
  if (!baseDn) return true;
  if (scope === 'base') return object.distinguishedName.toLowerCase() === baseDn.toLowerCase();
  if (scope === 'one-level') return parentDistinguishedName(object.distinguishedName)?.toLowerCase() === baseDn.toLowerCase();
  return isWithinDistinguishedName(object.distinguishedName, baseDn);
}

function getDirectoryObjectClassGuidPath(objectClasses: string[]): string[] {
  return objectClasses
    .map(name => DIRECTORY_SCHEMA_CLASS_GUIDS[name.toLowerCase()])
    .filter((guid): guid is string => !!guid);
}

function getDirectoryObjectClassGuids(object: DirectoryObjectRecord): Set<string> {
  return new Set(getDirectoryObjectClassGuidPath(object.objectClasses).map(guid => guid.toLowerCase()));
}

function getDirectoryAttributeObjectTypePath(object: DirectoryObjectRecord, attributeName: string): string[] {
  const catalogEntry = Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .find(attribute => attribute.ldapDisplayName.toLowerCase() === attributeName.toLowerCase());
  if (!catalogEntry) return [];
  const structuralClass = getStructuralDirectoryClass(object);
  const classGuid = object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
    ? 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
    : structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;
  return [classGuid, catalogEntry.attributeSecurityGuid, catalogEntry.schemaIdGuid]
    .filter((guid): guid is string => !!guid);
}

// Identity metadata is a separate, minimal projection in the simulator.
// Only cataloged attributes are exposed through the authenticated attribute bag.
const DIRECTORY_IDENTITY_READ_FIELDS = new Set([
  'name', 'cn', 'ou', 'dc', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid'
]);


function directoryFilterAttributeNames(filter: Parameters<typeof matchesDirectoryFilter>[1]): string[] {
  if (filter.op === 'and' || filter.op === 'or') return (filter.filters || []).flatMap(directoryFilterAttributeNames);
  if (filter.op === 'not') return filter.filter ? directoryFilterAttributeNames(filter.filter) : [];
  return [String(filter.attribute || '').toLowerCase()];
}

function validateDirectoryClassAttributeChanges(
  objectClass: DirectoryObjectClassName,
  changes: Record<string, DirectoryAttributeValue[]>,
  existingAttributes?: Record<string, DirectoryAttributeValue[]>
): { ok: true } | { ok: false; message: string } {
  const definition = DIRECTORY_CLASS_CATALOG[objectClass];
  const allowed = new Set(definition.mayContain.map(name => name.toLowerCase()));
  for (const name of Object.keys(changes)) {
    if (!allowed.has(name.toLowerCase())) {
      return { ok: false, message: 'The attribute ' + name + ' is not permitted on the ' + objectClass + ' object class.' };
    }
  }
  for (const required of definition.mustContain) {
    const changedName = Object.keys(changes).find(name => name.toLowerCase() === required.toLowerCase());
    const existingName = Object.keys(existingAttributes || {}).find(name => name.toLowerCase() === required.toLowerCase());
    const values = changedName ? changes[changedName] : existingName ? existingAttributes?.[existingName] : undefined;
    if (!values?.length) {
      return { ok: false, message: 'The required attribute ' + required + ' must be present on the ' + objectClass + ' object class.' };
    }
  }
  return { ok: true };
}

function getStructuralDirectoryClass(object: DirectoryObjectRecord): DirectoryObjectClassName | null {
  if (object.objectClasses.includes('computer')) return 'computer';
  if (object.objectClasses.includes('group')) return 'group';
  if (object.objectClasses.includes('user')) return 'user';
  if (object.objectClasses.includes('organizationalUnit')) return 'organizationalUnit';
  if (object.objectClasses.includes('container')) return 'container';
  return null;
}

function normalizeWritableAttributes(input: Record<string, DirectoryAttributeValue[]>): {
  ok: true;
  attributes: Record<string, DirectoryAttributeValue[]>;
} | { ok: false; message: string } {
  const attributes: Record<string, DirectoryAttributeValue[]> = {};
  const canonicalNames = new Map(Object.values(DIRECTORY_ATTRIBUTE_CATALOG).map(definition => [definition.ldapDisplayName.toLowerCase(), definition.ldapDisplayName]));
  for (const [providedName, values] of Object.entries(input)) {
    const name = canonicalNames.get(providedName.toLowerCase());
    if (!name) return { ok: false, message: 'The attribute ' + providedName + ' is unknown, linked, or system-managed.' };
    const definition = DIRECTORY_ATTRIBUTE_CATALOG[name];
    if (!Array.isArray(values)) return { ok: false, message: 'The attribute ' + name + ' must be represented as a value array.' };
    if (definition.systemOnly) return { ok: false, message: 'The attribute ' + name + ' is system-managed.' };
    if (definition.singleValued && values.length > 1) return { ok: false, message: 'The attribute ' + name + ' is single-valued.' };
    if (values.some(value => value.type !== definition.attributeSyntax)) return { ok: false, message: 'The attribute ' + name + ' has an invalid value syntax.' };
    if (definition.maxLength && values.some(value => value.type === 'string' && value.value.length > definition.maxLength!)) {
      return { ok: false, message: 'The attribute ' + name + ' exceeds its maximum length.' };
    }
    if (name === 'sAMAccountName' && values.some(value => value.type === 'string'
      && (value.value.length < 1 || value.value.length > 20
        || ['"', '/', String.fromCharCode(92), '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>'].some(character => value.value.includes(character))
        || value.value.endsWith('.')))) {
      return { ok: false, message: 'The sAMAccountName contains unsupported characters or is too long.' };
    }
    if (name === 'userPrincipalName' && values.some(value => value.type === 'string'
      && (!value.value.includes('@') || value.value.startsWith('@') || value.value.endsWith('@')))) {
      return { ok: false, message: 'The userPrincipalName must contain a valid account and suffix.' };
    }
    if (name === 'dNSHostName' && values.some(value => value.type === 'string' && !normalizeDomainDnsName(value.value))) {
      return { ok: false, message: 'The dNSHostName must be a valid fully-qualified DNS name.' };
    }
    if (name === 'userAccountControl' && values.some(value => value.type === 'integer' && (value.value < 0 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The userAccountControl value is outside the supported range.' };
    }
    if (name === 'primaryGroupID' && values.some(value => value.type === 'integer' && (value.value < 1 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The primaryGroupID value is outside the supported range.' };
    }
    if (name === 'groupType' && values.some(value => value.type === 'integer' && (value.value < -0x80000000 || value.value > 0x7fffffff))) {
      return { ok: false, message: 'The groupType value is outside the signed 32-bit range.' };
    }
    attributes[name] = structuredClone(values);
  }
  return { ok: true, attributes };
}

function findDirectoryWriter(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Directory writes require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Directory writes are currently restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected writable Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica || replica.mode !== 'writable') {
    return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no writable Replica for this Naming Context.' } };
  }
  return { ok: true, domain, dc, replica };
}

function findDirectoryReader(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'GPO reads require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'GPO reads are restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica) return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no Replica for this Naming Context.' } };
  return { ok: true, domain, dc, replica };
}

function validateUniqueDirectoryAttributes(
  lab: LabRecord,
  partitionId: string,
  attributes: Record<string, DirectoryAttributeValue[]>,
  exceptObjectId?: string
): DirectoryEngineError | null {
  const sam = attributes.sAMAccountName?.find(value => value.type === 'string');
  if (sam && Object.values(lab.runtimeState.directoryReplicas).some(replica => replica.partitionId === partitionId
    && Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value.toLowerCase() === sam.value.toLowerCase())))) {
    return { code: 'DIRECTORY_SAM_EXISTS', message: 'The sAMAccountName is already in use in this Domain.' };
  }
  const upn = attributes.userPrincipalName?.find(value => value.type === 'string');
  if (upn && Object.values(lab.runtimeState.directoryReplicas).some(replica =>
    Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.userPrincipalName?.some(value => value.type === 'string' && value.value.toLowerCase() === upn.value.toLowerCase())))) {
    return { code: 'DIRECTORY_UPN_EXISTS', message: 'The userPrincipalName is already in use in this Forest.' };
  }
  return null;
}

function collectDirectorySubtree(replica: DirectoryReplicaState, rootId: string): DirectoryObjectRecord[] {
  const result: DirectoryObjectRecord[] = [];
  const queue = [rootId];
  const seen = new Set<string>();
  while (queue.length) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const object = replica.objects[id];
    if (!object) continue;
    result.push(object);
    for (const child of Object.values(replica.objects)) {
      if (child.lifecycle === 'live' && child.parentId === id) queue.push(child.id);
    }
  }
  return result;
}

function directoryDnConflict(
  replica: DirectoryReplicaState,
  distinguishedName: string,
  excludedIds: Set<string>
): boolean {
  const canonical = distinguishedName.toLowerCase();
  return Object.values(replica.objects).some(object =>
    object.lifecycle === 'live' && !excludedIds.has(object.id)
    && object.distinguishedName.toLowerCase() === canonical
  );
}

function isDirectoryContainer(object: DirectoryObjectRecord): boolean {
  return ['domainDNS', 'organizationalUnit', 'container', 'builtinDomain'].some(name => object.objectClasses.includes(name));
}

function isProtectedDirectoryObject(object: DirectoryObjectRecord): boolean {
  if (object.namingContextRoot || object.objectClasses.includes('domainDNS')) return true;
  if (object.objectSid && /-(500|502)$/.test(object.objectSid)) return true;
  return ['Domain Admins', 'Domain Controllers', 'Enterprise Admins', 'Schema Admins', 'Administrators']
    .some(name => object.rdnValue.toLowerCase() === name.toLowerCase());
}

type SecurityDescriptorSection = 'dacl' | 'sacl';
type InheritedAceView = AccessControlEntry & {
  inheritedFromObjectId: string;
  inheritedFromDistinguishedName: string;
};

function computeInheritedAces(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  section: SecurityDescriptorSection
): { ok: true; aces: InheritedAceView[] } | { ok: false; message: string } {
  const descriptorId = object.securityDescriptorId;
  const targetDescriptor = descriptorId ? replica.securityDescriptors[descriptorId] : undefined;
  if (!targetDescriptor) return { ok: false, message: 'The target Directory Object has no Security Descriptor.' };
  const protectedFlag = section === 'dacl' ? 'DACL_PROTECTED' : 'SACL_PROTECTED';
  if (targetDescriptor.controlFlags.includes(protectedFlag)) return { ok: true, aces: [] };

  const ancestors: DirectoryObjectRecord[] = [];
  const visited = new Set<string>();
  let parentId = object.parentId;
  while (parentId) {
    if (visited.has(parentId)) return { ok: false, message: 'The Directory parent chain contains a cycle.' };
    visited.add(parentId);
    const parent = replica.objects[parentId];
    if (!parent) return { ok: false, message: 'The Directory parent chain references a missing object.' };
    ancestors.push(parent);
    if (ancestors.length > 256) return { ok: false, message: 'The Directory parent chain exceeds the inheritance depth limit.' };
    parentId = parent.parentId;
  }
  ancestors.reverse();

  const targetIsContainer = isDirectoryContainer(object);
  const targetClassGuids = getDirectoryObjectClassGuids(object);
  const inherited: InheritedAceView[] = [];
  // Windows places ACEs inherited from the direct parent before ACEs inherited
  // from the grandparent and more distant ancestors.
  for (let ancestorIndex = ancestors.length - 1; ancestorIndex >= 0; ancestorIndex -= 1) {
    const ancestor = ancestors[ancestorIndex];
    const ancestorDescriptor = ancestor.securityDescriptorId
      ? replica.securityDescriptors[ancestor.securityDescriptorId]
      : undefined;
    if (!ancestorDescriptor) return { ok: false, message: 'An ancestor Directory Object has no Security Descriptor.' };

    const blockedByProtectedIntermediate = ancestors.slice(ancestorIndex + 1).some(intermediate => {
      const descriptor = intermediate.securityDescriptorId
        ? replica.securityDescriptors[intermediate.securityDescriptorId]
        : undefined;
      return descriptor?.controlFlags.includes(protectedFlag) || false;
    });
    if (blockedByProtectedIntermediate) continue;

    const distance = ancestors.length - ancestorIndex;
    for (const ace of ancestorDescriptor[section]) {
      if (ace.inherited || ace.inheritanceFlags.length === 0) continue;
      if (ace.inheritedObjectTypeGuid
        && !targetClassGuids.has(ace.inheritedObjectTypeGuid.replace(/[{}]/g, '').toLowerCase())) continue;

      const noPropagate = ace.propagationFlags.includes('no-propagate');
      if (noPropagate && distance > 1) continue;
      const containerInherit = ace.inheritanceFlags.includes('container-inherit');
      const objectInherit = ace.inheritanceFlags.includes('object-inherit');
      const appliesToTarget = targetIsContainer ? containerInherit : objectInherit;
      const propagatesThroughTarget = targetIsContainer && (containerInherit || objectInherit) && !noPropagate;
      if (!appliesToTarget && !propagatesThroughTarget) continue;

      let propagationFlags = ace.propagationFlags.filter(flag => flag !== 'no-propagate');
      if (targetIsContainer && !containerInherit && objectInherit) {
        if (!propagationFlags.includes('inherit-only')) propagationFlags.push('inherit-only');
      } else {
        propagationFlags = propagationFlags.filter(flag => flag !== 'inherit-only');
      }
      let inheritanceFlags = [...ace.inheritanceFlags];
      if (noPropagate || !targetIsContainer) {
        inheritanceFlags = [];
        propagationFlags = [];
      }

      const creatorSid = ace.trusteeSid.toUpperCase();
      const inheritedTrusteeSid = creatorSid === 'S-1-3-0'
        ? targetDescriptor.ownerSid || ace.trusteeSid
        : creatorSid === 'S-1-3-1'
          ? targetDescriptor.groupSid || ace.trusteeSid
          : ace.trusteeSid;
      inherited.push({
        ...ace,
        trusteeSid: inheritedTrusteeSid,
        inheritanceFlags,
        propagationFlags,
        inherited: true,
        inheritedFromObjectId: ancestor.id,
        inheritedFromDistinguishedName: ancestor.distinguishedName
      });
    }
  }
  return { ok: true, aces: inherited };
}

// Use the same effective DACL for directory and credential operations.
export function checkDirectoryObjectAccess(
  replica: DirectoryReplicaState, object: DirectoryObjectRecord, context: Pick<DirectoryAuthContext, 'principalSid' | 'tokenSids'>,
  requestedAccessMask: number, objectTypeGuid?: string, objectTypePath?: string[]
): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } {
  const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
  if (!descriptor) return { granted: false };
  const inherited = computeInheritedAces(replica, object, 'dacl');
  if (!inherited.ok) return { granted: false };
  const result = evaluateDirectoryAccess({
    descriptor, object, principalSid: context.principalSid, tokenSids: context.tokenSids,
    requestedAccessMask, objectTypeGuid, objectTypePath, inheritedAces: inherited.aces
  });
  return { granted: result.granted, result };
}

function hasInvalidRdnControlCharacters(value: string): boolean {
  return Array.from(value).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127);
}

function updateDirectorySubtreeDns(
  replica: DirectoryReplicaState,
  subtree: DirectoryObjectRecord[],
  root: DirectoryObjectRecord,
  parent: DirectoryObjectRecord | null,
  newRdnValue: string | null,
  allocator: { value: number },
  now: number
): void {
  if (newRdnValue != null) {
    root.rdnValue = newRdnValue;
    root.attributes.name = stringValue(newRdnValue);
    root.attributes[root.rdnAttribute.toLowerCase()] = stringValue(newRdnValue);
  }
  root.parentId = parent?.id;
  const subtreeIds = new Set(subtree.map(object => object.id));
  for (const object of subtree) {
    if (object.id === root.id) {
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + (parent ? ',' + parent.distinguishedName : '');
    } else {
      const currentParent = object.parentId ? replica.objects[object.parentId] : undefined;
      if (!currentParent || !subtreeIds.has(currentParent.id)) continue;
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + ',' + currentParent.distinguishedName;
    }
    object.modifiedAt = now;
    object.usnChanged = ++allocator.value;
  }
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function synchronizeDirectoryUsn(lab: LabRecord, dcId: string, allocator: { value: number }): void {
  for (const replica of Object.values(lab.runtimeState.directoryReplicas)) {
    if (replica.domainControllerId !== dcId) continue;
    replica.highestCommittedUsn = Math.max(replica.highestCommittedUsn, allocator.value);
    replica.upToDatenessVector[replica.invocationId] = Math.max(replica.upToDatenessVector[replica.invocationId] || 0, allocator.value);
  }
}

type DirectoryGroupScope = 'global' | 'universal' | 'domain-local';
type MembershipSource = 'linked' | 'primary-group';

interface DirectoryGroupTypeInfo {
  scope: DirectoryGroupScope;
  securityEnabled: boolean;
}

interface GroupMemberProjection {
  object: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaGroupIds: string[];
}

interface MemberOfProjection {
  group: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaObjectIds: string[];
}

function groupTypeInfoFromValue(value: number): DirectoryGroupTypeInfo | null {
  const flags = value >>> 0;
  const scopeBits = flags & 0x0000000e;
  const scope: DirectoryGroupScope | null = scopeBits === 0x2
    ? 'global'
    : scopeBits === 0x4
      ? 'domain-local'
      : scopeBits === 0x8
        ? 'universal'
        : null;
  return scope ? { scope, securityEnabled: (flags & 0x80000000) !== 0 } : null;
}

function groupTypeInfo(group: DirectoryObjectRecord): DirectoryGroupTypeInfo | null {
  if (!group.objectClasses.includes('group')) return null;
  const value = group.attributes.groupType?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? groupTypeInfoFromValue(value.value) : null;
}

function isUserOrComputer(object: DirectoryObjectRecord): boolean {
  return object.objectClasses.includes('user') || object.objectClasses.includes('computer');
}

function primaryGroupIdOf(object: DirectoryObjectRecord): number | null {
  const value = object.attributes.primaryGroupID?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}

function groupRidForDomain(group: DirectoryObjectRecord, domainSid: string): number | null {
  const prefix = domainSid + '-';
  if (!group.objectSid?.startsWith(prefix)) return null;
  const ridText = group.objectSid.slice(prefix.length);
  if (!/^\d+$/.test(ridText)) return null;
  const rid = Number(ridText);
  return Number.isSafeInteger(rid) && rid > 0 ? rid : null;
}

function findPrimaryGroupByRid(replica: DirectoryReplicaState, domainSid: string, rid: number): DirectoryObjectRecord | null {
  const sid = domainSid + '-' + rid;
  return Object.values(replica.objects).find(object =>
    object.lifecycle === 'live' && object.objectClasses.includes('group') && object.objectSid === sid
  ) || null;
}

function isPrimaryGroupMember(group: DirectoryObjectRecord, member: DirectoryObjectRecord, domainSid: string): boolean {
  const groupRid = groupRidForDomain(group, domainSid);
  return groupRid != null && primaryGroupIdOf(member) === groupRid;
}

function groupScopeAllowsMember(parentScope: DirectoryGroupScope, memberScope: DirectoryGroupScope): boolean {
  if (parentScope === 'global') return memberScope === 'global';
  if (parentScope === 'universal') return memberScope === 'global' || memberScope === 'universal';
  return true;
}

function wouldCreateGroupCycle(replica: DirectoryReplicaState, parentGroupId: string, memberGroupId: string): boolean {
  const pending: Array<{ groupId: string; depth: number }> = [{ groupId: memberGroupId, depth: 0 }];
  const visited = new Set<string>();
  while (pending.length) {
    const current = pending.pop()!;
    if (current.groupId === parentGroupId) return true;
    if (visited.has(current.groupId)) continue;
    visited.add(current.groupId);
    if (current.depth >= 32) return true;
    for (const link of Object.values(replica.linkedValues)) {
      if (link.kind !== 'member' || link.sourceObjectId !== current.groupId) continue;
      const target = replica.objects[link.targetObjectId];
      if (target?.lifecycle === 'live' && target.objectClasses.includes('group')) {
        pending.push({ groupId: target.id, depth: current.depth + 1 });
      }
    }
  }
  return visited.size > 10000;
}

function directGroupMembers(replica: DirectoryReplicaState, group: DirectoryObjectRecord, domainSid: string): GroupMemberProjection[] {
  const members = new Map<string, GroupMemberProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.sourceObjectId !== group.id) continue;
    const object = replica.objects[link.targetObjectId];
    if (!object || object.lifecycle !== 'live') continue;
    members.set(object.id, { object, membershipTypes: ['linked'], viaGroupIds: [group.id] });
  }
  const groupRid = groupRidForDomain(group, domainSid);
  if (groupRid != null) {
    for (const object of Object.values(replica.objects)) {
      if (object.lifecycle !== 'live' || !isUserOrComputer(object) || primaryGroupIdOf(object) !== groupRid) continue;
      const existing = members.get(object.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        members.set(object.id, { object, membershipTypes: ['primary-group'], viaGroupIds: [group.id] });
      }
    }
  }
  return [...members.values()];
}

function listGroupMembers(replica: DirectoryReplicaState, rootGroup: DirectoryObjectRecord, domainSid: string, recursive: boolean): GroupMemberProjection[] {
  const results = new Map<string, GroupMemberProjection>();
  const pending: Array<{ groupId: string; depth: number; path: string[] }> = [
    { groupId: rootGroup.id, depth: 0, path: [] }
  ];
  const visitedGroups = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedGroups.has(current.groupId)) continue;
    visitedGroups.add(current.groupId);
    const group = replica.objects[current.groupId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    const path = [...current.path, group.id];
    for (const member of directGroupMembers(replica, group, domainSid)) {
      const existing = results.get(member.object.id);
      if (existing) {
        for (const source of member.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const groupId of path) if (!existing.viaGroupIds.includes(groupId)) existing.viaGroupIds.push(groupId);
      } else {
        results.set(member.object.id, { object: member.object, membershipTypes: [...member.membershipTypes], viaGroupIds: path });
      }
      if (recursive && member.object.objectClasses.includes('group') && current.depth < 32) {
        pending.push({ groupId: member.object.id, depth: current.depth + 1, path });
      }
    }
  }
  return [...results.values()].sort((left, right) => left.object.distinguishedName.localeCompare(right.object.distinguishedName));
}

function directMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string): MemberOfProjection[] {
  const groups = new Map<string, MemberOfProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.targetObjectId !== object.id) continue;
    const group = replica.objects[link.sourceObjectId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    groups.set(group.id, { group, membershipTypes: ['linked'], viaObjectIds: [object.id] });
  }
  const primaryGroupId = primaryGroupIdOf(object);
  if (primaryGroupId != null) {
    const group = findPrimaryGroupByRid(replica, domainSid, primaryGroupId);
    if (group) {
      const existing = groups.get(group.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        groups.set(group.id, { group, membershipTypes: ['primary-group'], viaObjectIds: [object.id] });
      }
    }
  }
  return [...groups.values()];
}

function listObjectMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string, recursive: boolean): MemberOfProjection[] {
  const results = new Map<string, MemberOfProjection>();
  const pending: Array<{ objectId: string; depth: number; path: string[] }> = [
    { objectId: object.id, depth: 0, path: [] }
  ];
  const visitedObjects = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedObjects.has(current.objectId)) continue;
    visitedObjects.add(current.objectId);
    const currentObject = replica.objects[current.objectId];
    if (!currentObject || currentObject.lifecycle !== 'live') continue;
    const path = [...current.path, current.objectId];
    for (const membership of directMemberOfGroups(replica, currentObject, domainSid)) {
      const existing = results.get(membership.group.id);
      if (existing) {
        for (const source of membership.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const objectId of path) if (!existing.viaObjectIds.includes(objectId)) existing.viaObjectIds.push(objectId);
      } else {
        results.set(membership.group.id, { group: membership.group, membershipTypes: [...membership.membershipTypes], viaObjectIds: path });
      }
      if (recursive && current.depth < 32) pending.push({ objectId: membership.group.id, depth: current.depth + 1, path });
    }
  }
  return [...results.values()].sort((left, right) => left.group.distinguishedName.localeCompare(right.group.distinguishedName));
}

// Internal transaction helper. Caller is responsible for revalidating the
// selected DC, credentials, revisions and CreateChild permission.
export function stageDomainJoinAccount(
  lab: LabRecord, machineId: string, computerName: string, dc: DomainControllerState, domain: DomainState,
  replica: DirectoryReplicaState, parent: DirectoryObjectRecord, credential: MachineTrustPair,
  actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string }> {
  const machine = lab.runtimeState.machines[machineId];
  const machineName = String(computerName || '').trim().toUpperCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(machineName) || /^\d+$/.test(machineName)) {
    return failure('DIRECTORY_INVALID_REQUEST', 'The Runtime computer name must be a valid 1 to 15 character Windows name.');
  }
  if (!machine) return failure('DIRECTORY_NOT_FOUND', 'The member Machine does not exist.');
  const fqdn = machineName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  if (machine.domainMembership) return failure('DIRECTORY_OBJECT_EXISTS', 'A membership preparation already exists.');
  const attributes = {
    name: stringValue(machineName), cn: stringValue(machineName),
    sAMAccountName: stringValue(machineName + '$'), dNSHostName: stringValue(fqdn),
    servicePrincipalName: ['HOST/' + machineName, 'HOST/' + fqdn, 'RestrictedKrbHost/' + machineName, 'RestrictedKrbHost/' + fqdn].map(value => ({ type: 'string' as const, value })),
    userAccountControl: integerValue(4098), primaryGroupID: integerValue(515)
  };
  const spns = new Set(attributes.servicePrincipalName.map(v => v.value.toLowerCase()));
  const candidates = Object.values(replica.objects).filter(object => object.lifecycle === 'live' &&
    ((object.parentId === parent.id && object.rdnValue.toLowerCase() === machineName.toLowerCase()) ||
      object.attributes.sAMAccountName?.some(v => v.type === 'string' && v.value.toLowerCase() === (machineName + '$').toLowerCase()) ||
      object.attributes.dNSHostName?.some(v => v.type === 'string' && v.value.toLowerCase() === fqdn) ||
      object.attributes.servicePrincipalName?.some(v => v.type === 'string' && spns.has(v.value.toLowerCase()))));
  if (candidates.length > 1) return failure('DIRECTORY_OBJECT_EXISTS', 'Multiple Computer objects match this machine identity.');
  const existing = candidates[0];
  const primary = findPrimaryGroupByRid(replica, domain.domainSid, 515);
  const groupType = primary && groupTypeInfo(primary);
  if (!primary || !groupType || groupType.scope !== 'global' || !groupType.securityEnabled) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'Domain Computers must be a live security-enabled Global Group.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(r => r.domainControllerId === dc.id).map(r => r.highestCommittedUsn)) };
  let object: DirectoryObjectRecord;
  let reusedExistingAccount = false;
  if (existing) {
    const existingSam = existing.attributes.sAMAccountName?.find(v => v.type === 'string');
    const existingDns = existing.attributes.dNSHostName?.find(v => v.type === 'string');
    const existingUac = existing.attributes.userAccountControl?.find(v => v.type === 'integer');
    const metadata = replica.attributeReplicationMetadata[existing.id + ':unicodepwd'];
    if (!existing.objectClasses.includes('computer') || existing.parentId !== parent.id ||
      existing.rdnValue.toLowerCase() !== machineName.toLowerCase() ||
      existingSam?.value.toLowerCase() !== (machineName + '$').toLowerCase() ||
      existingDns?.value.toLowerCase() !== fqdn ||
      existingUac?.type !== 'integer' || (existingUac.value & 0x1000) === 0 || (existingUac.value & 2) === 0 ||
      existing.machineTrustRef || existing.credentialRef || !metadata) {
      return failure('DIRECTORY_OBJECT_EXISTS', 'A matching Computer object exists but is not a reusable disabled domain member account.');
    }
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes, existing.id);
    if (unique) return { ok: false, error: unique };
    const usn = ++allocator.value;
    existing.attributes = { ...existing.attributes, ...attributes };
    existing.machineTrustRef = credential.dc;
    existing.modifiedAt = now;
    existing.usnChanged = usn;
    metadata.version += 1;
    metadata.originatingChangeTime = now;
    metadata.originatingInvocationId = replica.invocationId;
    metadata.originatingUsn = usn;
    metadata.localUsn = usn;
    object = existing;
    reusedExistingAccount = true;
  } else {
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes);
    if (unique) return { ok: false, error: unique };
    const rid = domain.ridAllocation.nextRid;
    if (rid > (domain.ridAllocation.poolEnd || 0xffffffff)) return failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID pool is exhausted.');
    domain.ridAllocation.nextRid = rid + 1;
    object = addObject(replica, replica.partitionId, domain.domainSid, now, allocator,
      DIRECTORY_CLASS_CATALOG.computer.objectClasses, 'CN', machineName, parent, attributes,
      { objectSid: domain.domainSid + '-' + rid });
    object.machineTrustRef = credential.dc;
    replica.attributeReplicationMetadata[object.id + ':unicodepwd'] = {
      objectId: object.id, attributeName: 'unicodePwd', version: 1,
      originatingChangeTime: now, originatingInvocationId: replica.invocationId,
      originatingUsn: object.usnChanged, localUsn: object.usnChanged
    };
  }
  machine.domainMembership = { kind: 'account-provisioned', phase:'account-provisioned',
    secureChannelState:'not-established',domainId: domain.id,
    domainControllerId: dc.id, computerObjectId: object.id, computerName: machineName,
    preparedAt: now, machineTrustRef: credential.member };
  machine.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-join.account-provisioned',
    { machineId, domainId: domain.id, computerObjectId: object.id, trustEstablished: false, reusedExistingAccount }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: object.id }, directoryRevision: lab.runtimeState.directoryRevision };
}
function sameMachineTrustReference(a:MachineTrustReference|undefined,b:MachineTrustReference|undefined):boolean{
  return !!a&&!!b&&a.id===b.id&&a.pairId===b.pairId&&a.generation===b.generation&&
    a.endpoint===b.endpoint&&a.format===b.format;
}

// Internal transaction helper. The caller must have authenticated the existing
// secure channel and atomically rotated the encrypted member/DC vault pair.
export function disableDomainJoinMachineAccount(
  lab: LabRecord, machineId: string, expectedMemberReference: MachineTrustReference,
  expectedDcReference: MachineTrustReference, actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string; userAccountControl: number; accountRetained: true }> {
  const machine = lab.runtimeState.machines[machineId], membership = machine?.domainMembership;
  if (!machine || !membership?.machineTrustRef) return failure('DIRECTORY_NOT_FOUND', 'The machine has no domain membership.');
  if (membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
    return failure('DIRECTORY_REVISION_CONFLICT', 'Only a joined machine with an established secure channel can leave the Domain.');
  }
  if (!sameMachineTrustReference(membership.machineTrustRef, expectedMemberReference) ||
    expectedMemberReference.endpoint !== 'member' || expectedDcReference.endpoint !== 'dc' ||
    expectedMemberReference.pairId !== expectedDcReference.pairId ||
    expectedMemberReference.generation !== expectedDcReference.generation ||
    expectedMemberReference.id === expectedDcReference.id) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The member/DC machine-trust pair changed before Domain Leave.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica = domain && dc && dc.domainId === domain.id
    ? Object.values(lab.runtimeState.directoryReplicas).find(value =>
      value.domainControllerId === dc.id && value.partitionId === domain.namingContextPartitionId && value.mode === 'writable')
    : undefined;
  const account = replica?.objects[membership.computerObjectId];
  if (!domain || !dc || !replica || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')) {
    return failure('DIRECTORY_NOT_FOUND', 'The joined Computer account or writable Domain NC is unavailable.');
  }
  if (!account.machineTrustRef || !sameMachineTrustReference(account.machineTrustRef, expectedDcReference) || account.credentialRef) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The Domain Computer account no longer matches the established machine-trust pair.');
  }
  const uac = account.attributes.userAccountControl?.find(value => value.type === 'integer');
  const metadata = replica.attributeReplicationMetadata[account.id + ':useraccountcontrol'];
  if (!uac || uac.type !== 'integer' || (uac.value & 0x1000) === 0 || (uac.value & 2) !== 0 || !metadata) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'The Computer account is not an enabled workstation-trust account with replication metadata.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value => value.domainControllerId === dc.id).map(value => value.highestCommittedUsn)) };
  const usn = ++allocator.value;
  const disabledValue = uac.value | 2;
  account.attributes.userAccountControl = [{ type: 'integer', value: disabledValue }];
  account.modifiedAt = now;
  account.usnChanged = usn;
  metadata.version += 1;
  metadata.originatingChangeTime = now;
  metadata.originatingInvocationId = replica.invocationId;
  metadata.originatingUsn = usn;
  metadata.localUsn = usn;
  delete account.machineTrustRef;
  delete machine.domainMembership;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  machine.revision += 1;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-leave.completed', {
    machineId, domainId: domain.id, computerObjectId: account.id,
    previousUserAccountControl: uac.value, userAccountControl: disabledValue,
    computerAccountDeleted: false, machineTrustInvalidated: true
  }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: account.id, userAccountControl: disabledValue, accountRetained: true },
    directoryRevision: lab.runtimeState.directoryRevision };
}

export function rotateDomainJoinMachineTrust(
  lab:LabRecord,machineId:string,currentPair:MachineTrustPair,nextPair:MachineTrustPair,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no paired domain-join credential.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  if(currentPair.member.endpoint!=='member'||currentPair.dc.endpoint!=='dc'||
    currentPair.member.pairId!==currentPair.dc.pairId||
    currentPair.member.generation!==currentPair.dc.generation||
    !sameMachineTrustReference(membership.machineTrustRef,currentPair.member))
    return failure('DIRECTORY_REVISION_CONFLICT','The member machine-trust reference changed before password rotation.');
  if(nextPair.member.endpoint!=='member'||nextPair.dc.endpoint!=='dc'||
    nextPair.member.pairId!==nextPair.dc.pairId||nextPair.member.generation!==nextPair.dc.generation||
    nextPair.member.pairId===currentPair.member.pairId||
    nextPair.member.generation!==currentPair.member.generation+1||
    nextPair.dc.generation!==currentPair.dc.generation+1||
    nextPair.member.format!=='utf16le-machine-password'||nextPair.dc.format!=='utf16le-machine-password')
    return failure('DIRECTORY_SCHEMA_VIOLATION','The replacement machine-trust generation is invalid.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  if(!sameMachineTrustReference(account.machineTrustRef,currentPair.dc))
    return failure('DIRECTORY_REVISION_CONFLICT','The DC machine-trust reference changed before password rotation.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  const metadataKey=account.id+':unicodepwd';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The unicodePwd replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  account.machineTrustRef=nextPair.dc;
  membership.machineTrustRef=nextPair.member;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.machine-password-rotated',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:nextPair.dc.generation
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

// The member must first receive a disabled Computer object. Enabling it is a
// separate authorized directory mutation, not an incidental side effect of
// object creation or a test fixture edit.
export function enableDomainJoinMachineAccount(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string;userAccountControl:number}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')!=='account-provisioned')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine account is not awaiting enablement.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The member trust reference changed before account enablement.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  const dcReference=account.machineTrustRef;
  if(!dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||dcReference.id===expectedMemberReference.id||
    account.credentialRef)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The member and DC machine-trust references are not a valid pair.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&0x1000)===0||(uac.value&2)===0)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The Computer account is not in the expected disabled workstation-trust state.');
  const metadataKey=account.id+':useraccountcontrol';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The userAccountControl replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  const enabledValue=uac.value&~2;
  account.attributes.userAccountControl=[{type:'integer',value:enabledValue}];
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.account-enabled',{
    machineId,domainId:domain.id,computerObjectId:account.id,
    previousUserAccountControl:uac.value,userAccountControl:enabledValue
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id,userAccountControl:enabledValue},
    directoryRevision:lab.runtimeState.directoryRevision};
}

// Called only after the Host has verified mutual Netlogon authentication and
// both GetCapabilities authenticators. A new machine password invalidates
// this state and requires the channel to be established again.
export function markDomainJoinSecureChannelEstablished(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','A disabled Computer account cannot establish a machine secure channel.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine-trust generation changed during secure-channel establishment.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  const dcReference=account?.machineTrustRef;
  const uac=account?.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer')||
    !dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_REVISION_CONFLICT','The enabled Computer account no longer matches the authenticated machine trust.');
  if(membership.phase==='joined'&&membership.secureChannelState==='established')
    return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
  if(membership.phase!=='account-enabled')
    return failure('DIRECTORY_REVISION_CONFLICT','The membership lifecycle is not ready to establish its secure channel.');
  membership.phase='joined';
  membership.secureChannelState='established';
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.secure-channel-established',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:expectedMemberReference.generation
  },dc.id);
  event.actorSid=account.objectSid??'S-1-5-18';
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

function isPendingJoinAccount(lab: LabRecord, objectId: string): boolean {
  return Object.values(lab.runtimeState.machines).some(m => m.domainMembership?.computerObjectId === objectId);
}

export class DirectoryEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault = new SecretVault(),
    private readonly now: () => number = () => Date.now()
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    operation: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID(),
    authContext?: DirectoryAuthContext
  ): Promise<DirectoryEngineResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = DirectoryEngineRequestSchema.safeParse({ operation, arguments: args });
    if (!parsed.success) {
      return failure('DIRECTORY_INVALID_REQUEST', 'The Directory Engine request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      });
    }

    if (parsed.data.operation === 'forest.preflight') {
      const request = parsed.data.arguments;
      try {
        const lab = await this.repository.getLab(labId);
        const preflight = preflightFailure(lab, callerMachineId, runtimeId, this.now());
        if (preflight) return { ok: false, error: preflight };
        const dnsName = normalizeDomainDnsName(request.domainDnsName);
        const netbiosName = normalizeNetbiosName(request.netbiosName);
        if (!dnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
        if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');
        const functionalLevel = request.functionalLevel || 'WindowsServer2025';
        const forests = Object.values(lab.runtimeState.forests);
        const domains = Object.values(lab.runtimeState.domains);
        const controllers = Object.values(lab.runtimeState.domainControllers);
        if (!forests.length && !domains.length && !controllers.length) {
          return { ok: true, result: { mode: 'create' }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        // This is a read-only recovery hint, not a second bootstrap. Only the
        // same single forest, domain and DC can be resumed by its own Runtime.
        const dc = controllers.find(item => item.machineId === callerMachineId);
        const domain = dc && lab.runtimeState.domains[dc.domainId];
        const forest = domain && lab.runtimeState.forests[domain.forestId];
        if (forests.length !== 1 || domains.length !== 1 || controllers.length !== 1
          || !dc || !domain || !forest || dc.promotionState === 'failed'
          || domain.dnsName !== dnsName || domain.netbiosName !== netbiosName
          || forest.functionalLevel !== functionalLevel || domain.functionalLevel !== functionalLevel) {
          return failure('DIRECTORY_FOREST_EXISTS', 'A different Forest or Domain Controller already exists in this Lab.');
        }
        return {
          ok: true, result: { mode: 'resume', domain, domainController: dc },
          directoryRevision: lab.runtimeState.directoryRevision
        };
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The Forest prerequisites could not be read.');
      }
    }

    if (parsed.data.operation === 'forest.bootstrap') {
      const bootstrapArguments = parsed.data.arguments;
      let secretRef: SecretRef;
      try {
        secretRef = await this.secretVault.create(labId, 'dsrm-password', bootstrapArguments.dsrmPassword, callerMachineId);
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED', cause instanceof Error ? cause.message : 'The DSRM SecretRef could not be created.');
      }
      try {
        const result = await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const value = createForest(current, callerMachineId, runtimeId, bootstrapArguments, secretRef, this.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await this.secretVault.delete(labId, secretRef, callerMachineId);
        return result;
      } catch (cause) {
        await this.secretVault.delete(labId, secretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Forest could not be persisted.');
      }
    }

    const checkAccess = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requestedAccessMask: number,
      objectTypeGuid?: string,
      objectTypePath?: string[]
    ): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } => {
      // Calls without an Auth Context are reserved for trusted Host bootstrap/
      // provisioning code. WinLabRuntimeAdapter requires a live context for
      // every user-originated Directory mutation.
      if (!authContext) return { granted: true };
      if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) return { granted: false };
      return checkDirectoryObjectAccess(replica, object, authContext, requestedAccessMask, objectTypeGuid, objectTypePath);
    };

    // Hosted Runtime requires a live Host Auth Context for directory data
    // reads. Calls without a context here remain trusted Host-internal calls.
    // This deliberately conservative v1 visibility model requires ListChildren
    // on the ancestor chain, rather than simulating optional AD List Object mode.
    const isReadableIdentity = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean => {
      if (!authContext) return true;
      if (object.lifecycle !== 'live' || replica.domainControllerId !== authContext.domainControllerId) return false;
      const visited = new Set<string>([object.id]);
      let parentId = object.parentId;
      while (parentId) {
        if (visited.has(parentId) || visited.size > 256) return false;
        visited.add(parentId);
        const parent = replica.objects[parentId];
        if (!parent || parent.lifecycle !== 'live'
          || !checkAccess(lab, replica, parent, DirectoryAccessMask.ListChildren).granted) return false;
        parentId = parent.parentId;
      }
      return true;
    };

    const canReadAttribute = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: string): boolean => {
      if (!authContext) return true;
      const name = attribute.toLowerCase();
      if (DIRECTORY_IDENTITY_READ_FIELDS.has(name)) return true;
      const path = getDirectoryAttributeObjectTypePath(object, attribute);
      if (!path.length) return false;
      return checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    const projectReadableObject = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): DirectoryObjectRecord | null => {
      if (!authContext) return object;
      if (!isReadableIdentity(lab, replica, object)
        || !checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty).granted) return null;
      const { credentialRef: _credentialRef, machineTrustRef: _machineTrustRef, ...record } = object;
      const attributes: DirectoryObjectRecord['attributes'] = {};
      for (const [name, values] of Object.entries(object.attributes)) {
        // Identity fields are derived below, never copied from arbitrary
        // stored attributes. Unknown attribute GUIDs are withheld in v1.
        if (DIRECTORY_IDENTITY_READ_FIELDS.has(name.toLowerCase())) continue;
        if (canReadAttribute(lab, replica, object, name)) attributes[name] = values;
      }
      attributes.name = stringValue(object.rdnValue);
      attributes[object.rdnAttribute.toLowerCase()] = stringValue(object.rdnValue);
      return { ...record, attributes };
    };

    const mutationObjectResult = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord) =>
      projectReadableObject(lab, replica, object) || { id: object.id, redacted: true };

    const canReadDescriptor = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean =>
      !authContext || (isReadableIdentity(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadControl).granted);

    const canReadSacl = (): boolean => !authContext
      || authContext.principalSid === 'S-1-5-18'
      || authContext.tokenSids.includes('S-1-5-32-544');

    const visibleDescriptor = (descriptor: SecurityDescriptor) => !authContext ? descriptor : {
      ...descriptor,
      sacl: canReadSacl() ? descriptor.sacl : [],
      saclReadable: canReadSacl()
    };

    const canReadMembership = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: 'member' | 'memberof'): boolean => {
      if (!authContext) return true;
      const path = [...getDirectoryObjectClassGuidPath(object.objectClasses).slice(-1), ...DIRECTORY_MEMBERSHIP_READ_GUIDS[attribute]];
      return !!projectReadableObject(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    // member / memberOf are linked attributes in AD DS, not ordinary values in
    // the writable attribute bag. Project only direct links and apply the same
    // visibility checks used by the dedicated membership read operations.
    const projectSearchObject = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requiredLinkedAttributes: string[] = []
    ): DirectoryObjectRecord | null => {
      const projected = projectReadableObject(lab, replica, object);
      if (!projected) return null;
      const attributes = { ...projected.attributes };
      delete attributes.member;
      delete attributes.memberOf;

      const linkedDns = (attribute: 'member' | 'memberof'): DirectoryAttributeValue[] | null => {
        if (!canReadMembership(lab, replica, object, attribute)) return null;
        const relatedIds = Object.values(replica.linkedValues)
          .filter(link => link.kind === 'member' && (attribute === 'member'
            ? link.sourceObjectId === object.id : link.targetObjectId === object.id))
          .map(link => attribute === 'member' ? link.targetObjectId : link.sourceObjectId);
        const values: DirectoryAttributeValue[] = [];
        for (const relatedId of relatedIds) {
          const related = replica.objects[relatedId];
          if (!related || related.lifecycle !== 'live' || !projectReadableObject(lab, replica, related)) return null;
          if (attribute === 'memberof' && !canReadMembership(lab, replica, related, 'member')) return null;
          values.push({ type: 'dn', value: related.distinguishedName });
        }
        return values;
      };

      if (object.objectClasses.includes('group')) {
        const memberValues = linkedDns('member');
        if (memberValues === null && requiredLinkedAttributes.includes('member')) return null;
        if (memberValues !== null) attributes.member = memberValues;
      } else if (requiredLinkedAttributes.includes('member')) {
        // A non-Group has no member attribute; this is a real absence, not
        // an unreadable linked-value projection.
        delete attributes.member;
      }
      const memberOfValues = linkedDns('memberof');
      if (memberOfValues === null && requiredLinkedAttributes.includes('memberof')) return null;
      if (memberOfValues !== null) attributes.memberOf = memberOfValues;
      return { ...projected, attributes };
    };

    if (parsed.data.operation === 'security-descriptor.audit-check') {
      const auditArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for SACL auditing.');
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, this.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.'), changed: false };
          }
          const domain = current.runtimeState.domains[authContext.domainId];
          const locatedReplica = domain ? Object.values(current.runtimeState.directoryReplicas).find(candidate =>
            candidate.domainControllerId === authContext.domainControllerId
            && candidate.partitionId === domain.namingContextPartitionId
            && !!candidate.objects[auditArguments.objectId]
          ) : undefined;
          const object = locatedReplica?.objects[auditArguments.objectId];
          if (!locatedReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The audited Directory Object does not exist on the authenticated Domain Controller.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? locatedReplica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The audited object has no Security Descriptor.'), changed: false };
          if (!descriptor.controlFlags.includes('SACL_PRESENT')) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const inherited = computeInheritedAces(locatedReplica, object, 'sacl');
          if (!inherited.ok) return { value: failure('DIRECTORY_NOT_SUPPORTED', inherited.message), changed: false };
          const token = new Set([authContext.principalSid, ...authContext.tokenSids].map(value => value.toUpperCase()));
          const objectTypeGuids = new Set(getDirectoryObjectClassGuids(object));
          for (const attributeName of auditArguments.attributeNames) {
            for (const guid of getDirectoryAttributeObjectTypePath(object, attributeName)) objectTypeGuids.add(guid.toLowerCase());
          }
          const aces = [...descriptor.sacl, ...inherited.aces];
          const matched = aces.map((ace, index) => ({ ace, index })).filter(({ ace }) => {
            const auditFlags = ace.auditFlags || ['success', 'failure'];
            const objectTypeMatches = !ace.objectTypeGuid
              || objectTypeGuids.has(ace.objectTypeGuid.replace(/[{}]/g, '').toLowerCase());
            return ace.aceType === 'audit'
              && token.has(ace.trusteeSid.toUpperCase())
              && auditFlags.includes(auditArguments.outcome)
              && objectTypeMatches
              && (mapGenericRights(ace.accessMask) & auditArguments.requestedAccessMask) !== 0
              && !ace.propagationFlags.includes('inherit-only');
          });
          if (!matched.length) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const sequence = current.runtimeState.directoryEventSequence + 1;
          current.runtimeState.directoryEventSequence = sequence;
          const event = {
            id: makeId('directory-event'),
            labId: current.metadata.id,
            domainControllerId: authContext.domainControllerId,
            actorSid: authContext.principalSid,
            correlationId,
            sequence,
            simulatedAt: this.now(),
            recordedAt: this.now(),
            type: 'directory.object.access.audited',
            payload: {
              objectId: object.id,
              distinguishedName: object.distinguishedName,
              principalSid: authContext.principalSid,
              requestedAccessMask: auditArguments.requestedAccessMask,
              outcome: auditArguments.outcome,
              matchedAceIndexes: matched.map(item => item.index),
              matchedTrustees: [...new Set(matched.map(item => item.ace.trusteeSid))]
            }
          };
          current.runtimeState.directoryEvents.push(event);
          if (current.runtimeState.directoryEvents.length > 2000) current.runtimeState.directoryEvents.shift();
          return { value: { ok: true, result: { objectId: object.id, matched: true,
            matchedAceIndexes: matched.map(item => item.index), eventId: event.id },
            directoryRevision: current.runtimeState.directoryRevision }, changed: true };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'SACL audit evaluation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.access-check') {
      const accessArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for AccessCheck.');
      try {
        const lab = await this.repository.getLab(labId);
        if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
        }
        const located = Object.values(lab.runtimeState.directoryReplicas)
          .map(replica => ({ replica, object: replica.objects[accessArguments.objectId] }))
          .find(item => !!item.object);
        if (!located || !located.object || located.object.lifecycle !== 'live') {
          return failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.');
        }
        if (!canReadDescriptor(lab, located.replica, located.object)) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading AccessCheck diagnostics requires READ_CONTROL on the object.');
        }
        const descriptor = located.object.securityDescriptorId
          ? located.replica.securityDescriptors[located.object.securityDescriptorId]
          : undefined;
        if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.');
        const inherited = computeInheritedAces(located.replica, located.object, 'dacl');
        if (!inherited.ok) return failure('DIRECTORY_NOT_SUPPORTED', inherited.message);
        const attributeDefinition = accessArguments.objectTypeGuid
          ? Object.values(DIRECTORY_ATTRIBUTE_CATALOG).find(attribute =>
              attribute.schemaIdGuid.toLowerCase() === accessArguments.objectTypeGuid?.toLowerCase())
          : undefined;
        const propertyOnly = (accessArguments.requestedAccessMask
          & ~(DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty)) === 0;
        const result = evaluateDirectoryAccess({
          descriptor, object: located.object,
          principalSid: authContext.principalSid,
          tokenSids: authContext.tokenSids,
          requestedAccessMask: accessArguments.requestedAccessMask,
          objectTypeGuid: accessArguments.objectTypeGuid,
          ...(propertyOnly && attributeDefinition
            ? { objectTypePath: getDirectoryAttributeObjectTypePath(located.object, attributeDefinition.ldapDisplayName) }
            : {}),
          inheritedAces: inherited.aces
        });
        return { ok: true, result: { ...result, objectId: located.object.id, principalSid: authContext.principalSid }, directoryRevision: lab.runtimeState.directoryRevision };
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'AccessCheck could not be completed.');
      }
    }

    if (parsed.data.operation === 'gpo.gpt.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy updates require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[updateArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; policy updates are not supported for this GPO.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const path = updateArguments.relativePath.replace(/\\/g, '/');
          const segments = path.split('/');
          if (path !== updateArguments.relativePath || segments.length < 2
            || segments.some(segment => !segment || segment === '.' || segment === '..'
              || !/^[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?$/.test(segment))
            || segments[0].toLowerCase() !== (updateArguments.category === 'user' ? 'user' : 'machine')
            || segments.some(segment => segment.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO policy paths must be relative to the selected User or Machine GPT folder and cannot contain traversal or reserved file names.'), changed: false };
          }
          const decodedContent = decodeBase64Bytes(updateArguments.contentBase64);
          if (!decodedContent || decodedContent.length > 3_000_000) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The policy content must be canonical Base64 and no larger than 3 MB.'), changed: false };
          }
          const registryPolicyPath = (updateArguments.category === 'user' ? 'User/Registry.pol' : 'Machine/Registry.pol');
          const isRegistryPolicyFile = path.toLowerCase() === registryPolicyPath.toLowerCase();
          let extensionAttribute: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames' | null = null;
          let extensionEnabled = false;
          if (isRegistryPolicyFile) {
            if (!isValidRegistryPolicyFile(decodedContent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Registry.pol does not conform to the MS-GPREG version 1 message syntax.'), changed: false };
            }
            extensionAttribute = updateArguments.category === 'user'
              ? 'gPCUserExtensionNames' : 'gPCMachineExtensionNames';
            extensionEnabled = decodedContent.length > 8;
          }
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const currentVersion = versionAttribute?.value;
          if (typeof currentVersion !== 'number' || !Number.isInteger(currentVersion)
            || currentVersion < 0 || currentVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPC versionNumber is missing or invalid.'), changed: false };
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const gptIniPath = 'Policies/' + guidWithBraces + '/GPT.INI';
          const gptIniFile = sysvol.files[gptIniPath];
          const gptIniContent = gptIniFile?.contentBase64 ? decodeBase64Utf8(gptIniFile.contentBase64) : null;
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          if (!gptIniFile || gptIniFile.contentRef || !iniMatch || Number(iniMatch[1]) !== currentVersion
            || gptIniFile.version !== currentVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy updates are blocked until repaired.'), changed: false };
          }
          const versionPath = getDirectoryAttributeObjectTypePath(gpo, 'versionNumber');
          const permission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.WriteProperty, undefined, versionPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the GPC versionNumber attribute.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          let extensionListChanged = false;
          if (extensionAttribute) {
            const extensionPath = getDirectoryAttributeObjectTypePath(gpo, extensionAttribute);
            const extensionPermission = checkAccess(current, writer.replica, gpo,
              DirectoryAccessMask.WriteProperty, undefined, extensionPath);
            if (!extensionPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on the GPC ' + extensionAttribute + ' attribute.',
                extensionPermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const extensionUpdate = updateGpoExtensionNames(gpo, extensionAttribute, updateArguments.category, extensionEnabled);
            if (!extensionUpdate.ok) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO extension list is malformed; the Registry policy update was aborted.'), changed: false };
            }
            extensionListChanged = extensionUpdate.changed;
          }
          // MS-GPOL stores the User version in the upper 16 bits and the
          // Computer version in the lower 16 bits. A counter that wraps to
          // zero is reset to one (MS-GPOL 3.3.4.5 / 3.3.5.4).
          const userVersion = Math.floor(currentVersion / 0x10000);
          const computerVersion = currentVersion & 0xffff;
          const incrementVersion = (version: number) => {
            const next = (version + 1) & 0xffff;
            return next === 0 ? 1 : next;
          };
          const nextUserVersion = updateArguments.category === 'user'
            ? incrementVersion(userVersion) : userVersion;
          const nextComputerVersion = updateArguments.category === 'computer'
            ? incrementVersion(computerVersion) : computerVersion;
          const nextVersion = nextUserVersion * 0x10000 + nextComputerVersion;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const relativeFilePath = 'Policies/' + guidWithBraces + '/' + path;
          sysvol.files[relativeFilePath] = {
            path: relativeFilePath,
            contentBase64: updateArguments.contentBase64,
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.files[gptIniPath] = {
            path: gptIniPath,
            contentBase64: encodeBase64('[General]\r\nVersion=' + nextVersion + '\r\n'),
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.version += 1;
          gpo.attributes.versionNumber = integerValue(nextVersion);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':versionnumber';
          const previous = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'versionNumber',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          if (extensionAttribute && extensionListChanged) {
            const extensionMetadataKey = gpo.id + ':' + extensionAttribute.toLowerCase();
            const previousExtension = writer.replica.attributeReplicationMetadata[extensionMetadataKey];
            allocator.value += 1;
            writer.replica.attributeReplicationMetadata[extensionMetadataKey] = {
              objectId: gpo.id,
              attributeName: extensionAttribute,
              version: (previousExtension?.version || 0) + 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: allocator.value,
              localUsn: allocator.value
            };
          }
          gpo.usnChanged = allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.policy.updated', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            category: updateArguments.category,
            relativePath: path,
            gpcVersion: nextVersion,
            sysvolPath: relativeFilePath,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                category: updateArguments.category,
                relativePath: path,
                gpcVersion: nextVersion,
                gPCUserExtensionNames: gpo.attributes.gPCUserExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gPCMachineExtensionNames: gpo.attributes.gPCMachineExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gptIniPath,
                gptIniContentBase64: sysvol.files[gptIniPath].contentBase64,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO policy update could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.scope.options.update') {
      const optionsArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== optionsArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: optionsArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Block Inheritance changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[optionsArguments.scopeObjectId];
          if (!scope || scope.lifecycle !== 'live'
            || !scope.objectClasses.some(name => ['domaindns', 'organizationalunit'].includes(name.toLowerCase()))) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'Block Inheritance is supported only on Domain and Organizational Unit scopes.'), changed: false };
          }
          const optionsPath = getDirectoryAttributeObjectTypePath(scope, 'gPOptions');
          if (!optionsPath.length) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The gPOptions attribute is missing from the supported Directory Schema catalog.'), changed: false };
          const permission = checkAccess(current, writer.replica, scope,
            DirectoryAccessMask.WriteProperty, undefined, optionsPath);
          if (!permission.granted) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Changing Block Inheritance requires Write Property permission on gPOptions.',
            permission.result as unknown as Record<string, unknown>), changed: false };
          const previousOptions = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
          if (typeof previousOptions !== 'number' || !Number.isInteger(previousOptions)
            || previousOptions < 0 || previousOptions > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The scope gPOptions value is invalid.'), changed: false };
          }
          const nextOptions = (previousOptions & ~1) | (optionsArguments.blockInheritance ? 1 : 0);
          if (nextOptions === previousOptions) {
            return { value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: previousOptions,
              blockInheritance: (previousOptions & 1) !== 0, changed: false
            }, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          scope.attributes.gPOptions = integerValue(nextOptions);
          scope.modifiedAt = now;
          scope.usnChanged = ++allocator.value;
          const metadataKey = scope.id + ':gpoptions';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: scope.id,
            attributeName: 'gPOptions',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now,
            'directory.gpo.scope.options.updated', {
              scopeObjectId: scope.id,
              previousOptions,
              gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance
            }, writer.dc.id);
          return {
            value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance, changed: true
            }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy scope options could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.status.update') {
      const statusArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== statusArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: statusArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO status changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[statusArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const flagsPath = getDirectoryAttributeObjectTypePath(gpo, 'flags');
          if (!flagsPath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The flags attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, gpo,
            DirectoryAccessMask.WriteProperty, undefined, flagsPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Changing GPO status requires Write Property permission on the flags attribute.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const previousFlags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value;
          if (typeof previousFlags !== 'number' || !Number.isInteger(previousFlags)
            || previousFlags < 0 || previousFlags > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO flags attribute is missing or invalid.'), changed: false };
          }
          // Only bits 0 and 1 are defined by MS-GPOL. Preserve any
          // implementation-specific bits so changing one known state does
          // not silently destroy flags owned by a future extension.
          const nextFlags = ((previousFlags & ~3)
            | (statusArguments.userDisabled ? 1 : 0)
            | (statusArguments.computerDisabled ? 2 : 0)) >>> 0;
          if (nextFlags === previousFlags) {
            return {
              value: { ok: true, result: {
                gpoObjectId: gpo.id, flags: previousFlags,
                userDisabled: (previousFlags & 1) !== 0,
                computerDisabled: (previousFlags & 2) !== 0,
                changed: false
              }, directoryRevision: current.runtimeState.directoryRevision },
              changed: false
            };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          gpo.attributes.flags = integerValue(nextFlags);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':flags';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'flags',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.status.updated', {
            gpoObjectId: gpo.id,
            previousFlags,
            flags: nextFlags,
            userDisabled: statusArguments.userDisabled,
            computerDisabled: statusArguments.computerDisabled
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                flags: nextFlags,
                userDisabled: statusArguments.userDisabled,
                computerDisabled: statusArguments.computerDisabled,
                changed: true
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The GPO status could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.copy') {
      const copyArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== copyArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: copyArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO copying requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const source = writer.replica.objects[copyArguments.sourceGpoObjectId];
          if (!source || source.lifecycle !== 'live'
            || !source.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The source Group Policy Container does not exist.'), changed: false };
          }
          const sourceRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadProperty);
          const sourceControlRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadControl);
          if (!sourceRead.granted || !sourceControlRead.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Copying a GPO requires Read Property and Read Control on the source Group Policy Container.',
              { readProperty: sourceRead.result, readControl: sourceControlRead.result }), changed: false };
          }
          const sourceFunctionalityVersion = source.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          const sourceFlags = source.attributes.flags?.find(value => value.type === 'integer')?.value;
          const sourceDescriptor = source.securityDescriptorId
            ? writer.replica.securityDescriptors[source.securityDescriptorId] : undefined;
          if (sourceFunctionalityVersion !== 2 || typeof sourceFlags !== 'number'
            || !Number.isInteger(sourceFlags) || sourceFlags < 0 || sourceFlags > 0xffffffff
            || !sourceDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO functionality version, flags or Security Descriptor is invalid.'), changed: false };
          }
          const policies = source.parentId ? writer.replica.objects[source.parentId] : undefined;
          if (!policies || policies.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild,
            'f30e3bc2-9ff0-11d1-b603-0000f80367c1');
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.',
              createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const displayName = copyArguments.displayName.trim();
          if (Object.values(writer.replica.objects).some(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()))) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'A Group Policy Object with this display name already exists.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND',
            'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const sourceGuid = '{' + source.objectGuid.toUpperCase() + '}';
          const sourcePrefix = 'Policies/' + sourceGuid + '/';
          const sourceFiles = Object.entries(sysvol.files)
            .filter(([path]) => path.toLowerCase().startsWith(sourcePrefix.toLowerCase()));
          const gptIni = sourceFiles.find(([path]) => path.toLowerCase() === (sourcePrefix + 'GPT.INI').toLowerCase());
          if (!gptIni) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The source GPO has no GPT.INI file in the active SYSVOL Replica.'), changed: false };
          const sourceVersion = source.attributes.versionNumber?.find(value => value.type === 'integer')?.value;
          if (typeof sourceVersion !== 'number' || !Number.isInteger(sourceVersion)
            || sourceVersion < 0 || sourceVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO versionNumber attribute is missing or invalid.'), changed: false };
          }
          if (typeof gptIni[1].contentBase64 !== 'string') {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPT.INI content is missing.'), changed: false };
          }
          const gptBytes = decodeBase64Bytes(gptIni[1].contentBase64);
          const gptText = gptBytes ? new TextDecoder().decode(gptBytes) : '';
          const gptMatch = /^\[General\]\r?\nVersion=(\d+)\r?\n?$/.exec(gptText);
          if (!gptMatch || Number(gptMatch[1]) !== sourceVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPC versionNumber and GPT.INI Version do not match.'), changed: false };
          }
          let totalBytes = 0;
          const copiedFiles: Array<{ relativePath: string; contentBase64: string; version: number }> = [];
          const seenRelativePaths = new Set<string>();
          for (const [path, file] of sourceFiles) {
            const relativePath = path.slice(sourcePrefix.length);
            const normalizedPath = relativePath.toLowerCase();
            if (!relativePath || relativePath.split('/').some(segment =>
              !segment || segment === '.' || segment === '..' || segment.includes('\\'))
              || seenRelativePaths.has(normalizedPath)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains an unsafe or duplicate case-insensitive relative path.'), changed: false };
            }
            seenRelativePaths.add(normalizedPath);
            if (typeof file.contentBase64 !== 'string' || typeof file.version !== 'number'
              || !Number.isInteger(file.version) || file.version < 0) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains missing content or invalid file metadata.'), changed: false };
            }
            const bytes = decodeBase64Bytes(file.contentBase64);
            if (!bytes) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source SYSVOL file tree contains non-canonical Base64 content.'), changed: false };
            if ((normalizedPath === 'user/registry.pol' || normalizedPath === 'machine/registry.pol')
              && !isValidRegistryPolicyFile(bytes)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source GPO contains a Registry.pol file that does not conform to MS-GPREG.'), changed: false };
            }
            totalBytes += bytes.length;
            if (totalBytes > 20_000_000 || copiedFiles.length >= 2048) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED',
                'The source GPO exceeds the supported copy limits (20 MB / 2048 files).'), changed: false };
            }
            copiedFiles.push({
              relativePath,
              contentBase64: relativePath.toLowerCase() === 'gpt.ini'
                ? encodeBase64('[General]\r\nVersion=0\r\n') : file.contentBase64,
              version: relativePath.toLowerCase() === 'gpt.ini' ? 0 : file.version
            });
          }
          if (!copiedFiles.some(file => file.relativePath.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO file tree does not contain a valid GPT.INI entry.'), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const destinationPrefix = 'Policies/' + guidWithBraces + '/';
          const guidCollision = Object.values(writer.replica.objects).some(object =>
            object.objectGuid.toLowerCase() === guid)
            || Object.keys(sysvol.files).some(path => path.toLowerCase().startsWith(destinationPrefix.toLowerCase()));
          if (guidCollision) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'The generated GPO identifier already exists in the Directory or SYSVOL.'), changed: false };
          }
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const copiedAttributes: DirectoryObjectRecord['attributes'] = {
            displayName: stringValue(displayName),
            gPCFileSysPath: stringValue(domainPath),
            versionNumber: integerValue(0),
            gPCFunctionalityVersion: integerValue(2),
            flags: integerValue(sourceFlags)
          };
          for (const attribute of ['description', 'gPCUserExtensionNames', 'gPCMachineExtensionNames'] as const) {
            const values = source.attributes[attribute];
            if (values) copiedAttributes[attribute] = structuredClone(values);
          }
          const copied = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, now,
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, copiedAttributes,
            { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          const targetDescriptor = copied.securityDescriptorId
            ? writer.replica.securityDescriptors[copied.securityDescriptorId] : undefined;
          if (!targetDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The newly created GPO has no Security Descriptor.'), changed: false };
          }
          writer.replica.securityDescriptors[targetDescriptor.id] = {
            ...structuredClone(sourceDescriptor),
            id: targetDescriptor.id,
            revision: 1,
            sacl: canReadSacl() ? structuredClone(sourceDescriptor.sacl) : []
          };
          for (const [attribute, values] of Object.entries(copiedAttributes)) {
            const metadataKey = copied.id + ':' + attribute.toLowerCase();
            writer.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: copied.id,
              attributeName: attribute,
              version: 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: copied.usnChanged,
              localUsn: copied.usnChanged
            };
          }
          const copiedPaths: string[] = [];
          for (const file of copiedFiles) {
            const path = sourcePrefix.replace(sourceGuid, guidWithBraces) + file.relativePath;
            sysvol.files[path] = {
              path,
              contentBase64: file.contentBase64,
              version: file.version,
              modifiedAt: now
            };
            copiedPaths.push(path);
          }
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.copied', {
            sourceGpoObjectId: source.id,
            gpoObjectId: copied.id,
            sourceObjectGuid: source.objectGuid,
            objectGuid: copied.objectGuid,
            displayName,
            copiedSysvolPaths: copiedPaths,
            copiedLinkCount: 0,
            versionNumber: 0,
            flags: copied.attributes.flags?.[0]?.value ?? 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                sourceGpoObjectId: source.id,
                object: copied,
                copiedSysvolPaths: copiedPaths,
                copiedLinkCount: 0,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy Object could not be copied.');
      }
    }

    if (parsed.data.operation === 'gpo.delete') {
      const deleteArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== deleteArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: deleteArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO deletion requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[deleteArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const gpoParent = gpo.parentId ? writer.replica.objects[gpo.parentId] : undefined;
          const deleteObjectPermission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.Delete);
          const deleteChildPermission = gpoParent
            ? checkAccess(current, writer.replica, gpoParent, DirectoryAccessMask.DeleteChild,
              'f30e3bc2-9ff0-11d1-b603-0000f80367c1')
            : { granted: false };
          if (!deleteObjectPermission.granted && !deleteChildPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Deleting a GPO requires Delete on the Group Policy Container or Delete Child for groupPolicyContainer on its parent.',
              { deleteObject: deleteObjectPermission.result, deleteChild: deleteChildPermission.result }), changed: false };
          }
          const relatedLinks = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.targetObjectId === gpo.id);
          for (const link of relatedLinks) {
            const scope = writer.replica.objects[link.sourceObjectId];
            if (!scope || scope.lifecycle !== 'live') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A GPO link references a missing or deleted scope; deletion was aborted.'), changed: false };
            }
            const path = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
            const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty, undefined, path);
            if (!permission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Removing this GPO requires Write Property permission on gPLink at every linked scope.', {
                scopeObjectId: scope.id,
                accessCheck: permission.result
              }), changed: false };
            }
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const prefix = 'Policies/' + guidWithBraces + '/';
          const ownedPaths = Object.keys(sysvol.files).filter(path => path.toLowerCase().startsWith(prefix.toLowerCase()));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const link of relatedLinks) {
            delete writer.replica.linkedValues[link.id];
            allocator.value += 1;
          }
          const now = this.now();
          gpo.lifecycle = 'deleted';
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          for (const path of ownedPaths) delete sysvol.files[path];
          if (ownedPaths.length) sysvol.version += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.deleted', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            displayName: gpo.attributes.displayName?.find(value => value.type === 'string')?.value || gpo.rdnValue,
            removedLinkIds: relatedLinks.map(link => link.id),
            removedSysvolPaths: ownedPaths,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                removedLinkCount: relatedLinks.length,
                removedSysvolFileCount: ownedPaths.length,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be deleted.');
      }
    }

    if (parsed.data.operation === 'gpo.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO creation requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const displayName = createArguments.displayName.trim();
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const policies = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live' && object.rdnValue.toLowerCase() === 'policies'
            && !!object.parentId && writer.replica.objects[object.parentId]?.rdnValue.toLowerCase() === 'system');
          if (!policies) return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          const existing = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()));
          if (existing) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A Group Policy Object with this display name already exists.'), changed: false };
          const classGuid = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1';
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild, classGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, this.now(),
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, {
              displayName: stringValue(displayName),
              gPCFileSysPath: stringValue(domainPath),
              versionNumber: integerValue(0),
              gPCFunctionalityVersion: integerValue(2),
              flags: integerValue(0)
            }, { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          addDefaultGpoApplyAce(writer.replica, object);
          const relativePath = 'Policies/' + guidWithBraces + '/GPT.INI';
          sysvol.files[relativePath] = {
            path: relativePath,
            contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
            version: 0,
            modifiedAt: this.now()
          };
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.gpo.created', {
            gpoObjectId: object.id,
            objectGuid: object.objectGuid,
            displayName,
            sysvolPath: relativePath,
            versionNumber: 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: { object, sysvolFiles: [sysvol.files[relativePath]], sysvolReplicaVersion: sysvol.version },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be created.');
      }
    }

    if (parsed.data.operation === 'gpo.link.mutate') {
      const argumentsValue = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== argumentsValue.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: argumentsValue.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO link writes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[argumentsValue.scopeObjectId];
          const gpo = writer.replica.objects[argumentsValue.gpoObjectId];
          if (!scope || scope.lifecycle !== 'live' || !gpo || gpo.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The GPO or target scope does not exist on the active Domain Controller.'), changed: false };
          }
          if (scope.partitionId !== writer.replica.partitionId || gpo.partitionId !== writer.replica.partitionId) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO links must target objects in the same Domain Naming Context.'), changed: false };
          }
          const scopeClasses = scope.objectClasses.map(value => value.toLowerCase());
          if (!scopeClasses.includes('domaindns') && !scopeClasses.includes('organizationalunit')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'GPO links currently support Domain and OU scopes. AD Sites are not implemented yet.'), changed: false };
          }
          if (!gpo.objectClasses.some(value => value.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The target object is not a Group Policy Container.'), changed: false };
          }
          const gPLinkObjectTypePath = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
          if (!gPLinkObjectTypePath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The gPLink attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty,
            undefined, gPLinkObjectTypePath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the gPLink attribute of the target scope.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const links = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
            .sort((a, b) => (a.order || 1) - (b.order || 1));
          const existing = links.find(link => link.targetObjectId === gpo.id);
          const action = argumentsValue.action;
          if (action === 'link' && existing) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The GPO is already linked to this scope.'), changed: false };
          }
          if (action !== 'link' && !existing) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested GPO link does not exist.'), changed: false };
          }
          if (action === 'link' && links.length >= 4096) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'The target scope has reached the supported GPO link limit.'), changed: false };
          }
          const currentOrder = existing ? (existing.order || 1) : undefined;
          const requestedOrder = argumentsValue.order ?? (action === 'link' ? links.length + 1 : currentOrder || 1);
          const maximumOrder = action === 'link' ? links.length + 1 : links.length;
          if (requestedOrder < 1 || requestedOrder > maximumOrder) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The requested GPO link order is outside the valid range.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const originalOptions = existing?.options || 0;
          const originalOrders = new Map(links.map(link => [link.id, link.order || 1]));
          if (action === 'unlink') {
            delete writer.replica.linkedValues[existing!.id];
            allocator.value += 1;
            links.splice(links.findIndex(link => link.id === existing!.id), 1);
          } else if (action === 'link') {
            const flags = (argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0);
            addLinkedValue(writer.replica, writer.replica.partitionId, writer.replica.invocationId, allocator,
              scope.id, gpo.id, 'gpo-link', { order: requestedOrder, flags });
            const created = Object.values(writer.replica.linkedValues).find(link =>
              link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id)!;
            links.splice(requestedOrder - 1, 0, created);
          } else {
            const flags = ((argumentsValue.enabled ?? ((existing!.options || 0) & 1) === 0) ? 0 : 1)
              | ((argumentsValue.enforced ?? ((existing!.options || 0) & 2) !== 0) ? 2 : 0);
            existing!.options = flags;
            const oldIndex = links.findIndex(link => link.id === existing!.id);
            links.splice(oldIndex, 1);
            links.splice(requestedOrder - 1, 0, existing!);
          }
          for (let index = 0; index < links.length; index += 1) {
            const link = links[index];
            const order = index + 1;
            const flags = link.options || 0;
            const isNewLink = action === 'link' && link.targetObjectId === gpo.id;
            const optionsChanged = link.id === existing?.id && action === 'update' && originalOptions !== flags;
            const changed = !isNewLink && (originalOrders.get(link.id) !== order || optionsChanged);
            if (changed) {
              link.order = order;
              link.version += 1;
              link.originatingUsn = ++allocator.value;
            }
            // Options are encoded as bit 0 = disabled and bit 1 = enforced.
            link.options = flags;
          }
          writer.replica.highestCommittedUsn = Math.max(writer.replica.highestCommittedUsn, allocator.value);
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          const eventType = action === 'link' ? 'directory.gpo.linked'
            : action === 'unlink' ? 'directory.gpo.unlinked' : 'directory.gpo.link.updated';
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            scopeObjectId: scope.id,
            gpoObjectId: gpo.id,
            action,
            order: action === 'unlink' ? null : requestedOrder,
            options: action === 'unlink' ? null : (action === 'link'
              ? ((argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0))
              : (existing!.options || 0))
          }, writer.dc.id);
          const resultLink = Object.values(writer.replica.linkedValues).find(link =>
            link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id);
          return {
            value: {
              ok: true,
              result: { action, scopeObjectId: scope.id, gpoObjectId: gpo.id, link: resultLink || null },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO link mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, createArguments.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const objectClass = createArguments.objectClass;
          const classDefinition = DIRECTORY_CLASS_CATALOG[objectClass];
          const parent = writer.replica.objects[createArguments.parentObjectId];
          if (!parent || parent.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The parent Directory Object does not exist or is deleted.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, parent, DirectoryAccessMask.CreateChild, classDefinition.schemaIdGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission on the parent object.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          if (!classDefinition.systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected parent object is not an allowed superior for the ' + objectClass + ' object class.'), changed: false };
          }
          const rdnAttribute = classDefinition.rdnAttribute;
          const rdnValue = createArguments.rdnValue.trim();
          if (!rdnValue || Array.from(rdnValue).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The RDN value contains invalid control characters.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(createArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const classAttributeValidation = validateDirectoryClassAttributeChanges(objectClass, attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          const requiredAccount = objectClass === 'user' || objectClass === 'group' || objectClass === 'computer';
          if (Object.values(writer.replica.objects).some(object => object.lifecycle === 'live'
            && object.parentId === parent.id
            && object.rdnAttribute.toLowerCase() === rdnAttribute.toLowerCase()
            && object.rdnValue.toLowerCase() === rdnValue.toLowerCase())) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A child object with this RDN already exists.'), changed: false };
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, createArguments.partitionId, attributes);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };

          const classes = classDefinition.objectClasses;
          const systemAttributes = { ...attributes };
          systemAttributes.name = stringValue(rdnValue);
          systemAttributes[rdnAttribute.toLowerCase()] = stringValue(rdnValue);
          if (objectClass === 'user' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(512);
          if (objectClass === 'user' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(513);
          if (objectClass === 'computer' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(4096);
          if (objectClass === 'computer' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(515);
          if (objectClass === 'group' && !systemAttributes.groupType) systemAttributes.groupType = integerValue(-2147483646);
          if (objectClass === 'group') {
            const groupType = systemAttributes.groupType?.find(value => value.type === 'integer');
            if (groupType?.type !== 'integer' || !groupTypeInfoFromValue(groupType.value)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The groupType must define exactly one supported Global, Universal or Domain Local scope.'), changed: false };
            }
          } else if (systemAttributes.groupType) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'groupType can only be assigned to a Group object.'), changed: false };
          }
          if (objectClass !== 'user' && objectClass !== 'computer' && systemAttributes.primaryGroupID) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID is only valid on User and Computer objects.'), changed: false };
          }
          if (objectClass === 'user' || objectClass === 'computer') {
            const primaryGroupValue = systemAttributes.primaryGroupID?.find(value => value.type === 'integer');
            const defaultPrimaryGroupRid = objectClass === 'user' ? 513 : 515;
            if (authContext && primaryGroupValue?.type === 'integer'
              && primaryGroupValue.value !== defaultPrimaryGroupRid) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated object creation currently supports only the default primary group.'), changed: false };
            }
            const primaryGroup = primaryGroupValue?.type === 'integer'
              ? findPrimaryGroupByRid(writer.replica, writer.domain.domainSid, primaryGroupValue.value)
              : null;
            const primaryGroupType = primaryGroup ? groupTypeInfo(primaryGroup) : null;
            if (!primaryGroup || !primaryGroupType || primaryGroupType.scope !== 'global' || !primaryGroupType.securityEnabled) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID must reference an existing security-enabled Global Group in this Domain.'), changed: false };
            }
          }

          let objectSid: string | undefined;
          if (requiredAccount) {
            const rid = writer.domain.ridAllocation.nextRid;
            if (rid > (writer.domain.ridAllocation.poolEnd || 0xffffffff)) {
              return { value: failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID allocation pool is exhausted.'), changed: false };
            }
            objectSid = writer.domain.domainSid + '-' + rid;
            writer.domain.ridAllocation.nextRid = rid + 1;
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(
            writer.replica,
            createArguments.partitionId,
            writer.domain.domainSid,
            this.now(),
            allocator,
            classDefinition.objectClasses,
            rdnAttribute,
            rdnValue,
            parent,
            systemAttributes,
            {
              ...(objectSid ? { objectSid } : {}),
              ...(authContext?.principalSid ? {
                ownerSid: authContext.tokenSids.some(sid => sid.toUpperCase() === (writer.domain.domainSid + '-512').toUpperCase())
                  ? writer.domain.domainSid + '-512'
                  : authContext.principalSid
              } : {}),
              ...(authContext?.principalObjectId && writer.replica.objects[authContext.principalObjectId]
                ? {
                  groupSid: writer.domain.domainSid + '-' + (primaryGroupIdOf(writer.replica.objects[authContext.principalObjectId]) ?? 512)
                }
                : {})
            }
          );
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.created', {
            objectId: object.id,
            partitionId: object.partitionId,
            objectClass,
            distinguishedName: object.distinguishedName
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, writer.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be created.');
      }
    }

    if (parsed.data.operation === 'object.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[updateArguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          const object = located.object;
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          if (object.lifecycle !== 'live' || object.namingContextRoot) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Deleted objects and Naming Context roots cannot be updated through object.update.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(updateArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const structuralClass = getStructuralDirectoryClass(object);
          if (!structuralClass) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Updates for this Directory Object class are not implemented by the current Schema Catalog.'), changed: false };
          }
          const classAttributeValidation = validateDirectoryClassAttributeChanges(structuralClass, attributes, object.attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'primaryGroupID')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Use object.primary-group.set to change primaryGroupID so the referenced Group is validated.'), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'groupType')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Changing group scope is not supported by object.update; create a Group with its intended scope.'), changed: false };
          }
          for (const attributeName of Object.keys(attributes)) {
            const attributePermission = checkAccess(
              current,
              located.replica,
              object,
              DirectoryAccessMask.WriteProperty,
              undefined,
              getDirectoryAttributeObjectTypePath(object, attributeName)
            );
            if (!attributePermission.granted) {
              return { value: failure(
                'DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on attribute ' + attributeName + '.',
                { attributeName, accessCheck: attributePermission.result }
              ), changed: false };
            }
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, attributes, object.id);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const [attributeName, values] of Object.entries(attributes)) {
            const key = attributeName.toLowerCase();
            const existing = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
            if (!values.length) {
              if (existing) delete object.attributes[existing];
            } else {
              object.attributes[attributeName] = structuredClone(values);
            }
            const metadataKey = object.id + ':' + key;
            const previous = located.replica.attributeReplicationMetadata[metadataKey];
            const usn = ++allocator.value;
            located.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: object.id,
              attributeName,
              version: (previous?.version || 0) + 1,
              originatingChangeTime: this.now(),
              originatingInvocationId: located.replica.invocationId,
              originatingUsn: usn,
              localUsn: usn
            };
          }
          object.modifiedAt = this.now();
          object.usnChanged = allocator.value;
          located.replica.highestCommittedUsn = allocator.value;
          located.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.updated', {
            objectId: object.id,
            partitionId: object.partitionId,
            attributes: Object.keys(attributes)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, located.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be updated.');
      }
    }

    if (parsed.data.operation === 'group.member.add' || parsed.data.operation === 'group.member.remove') {
      const membershipRequest = parsed.data;
      const membershipArguments = membershipRequest.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== membershipArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: membershipArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.groupId]);
          const group = groupReplica?.objects[membershipArguments.groupId];
          if (!groupReplica || !group) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group does not exist.'), changed: false };
          const memberReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.memberId]);
          const member = memberReplica?.objects[membershipArguments.memberId];
          if (!memberReplica || !member) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group member does not exist.'), changed: false };
          if (groupReplica.id !== memberReplica.id || group.partitionId !== member.partitionId) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Cross-Naming-Context and cross-Domain group membership is not supported in Directory Engine v1.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The source object must be a live Group.'), changed: false };
          }
          if (member.lifecycle !== 'live') return { value: failure('DIRECTORY_NOT_FOUND', 'A deleted Directory Object cannot be added to or removed from a Group.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, groupReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== groupReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const membershipPermission = checkAccess(current, groupReplica, group, DirectoryAccessMask.WriteProperty);
          if (!membershipPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the Group.', membershipPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const parentGroupType = groupTypeInfo(group);
          if (!parentGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The Group has an invalid or unsupported groupType.'), changed: false };
          const memberIsGroup = member.objectClasses.includes('group');
          const memberIsUserOrComputer = isUserOrComputer(member);
          if (member.objectClasses.includes('foreignSecurityPrincipal')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Foreign Security Principal membership requires Trust and SID resolution, which are not implemented yet.'), changed: false };
          }
          if (!memberIsGroup && !memberIsUserOrComputer) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Group can contain only User, Computer or Group security principals in this phase.'), changed: false };
          }
          if (memberIsGroup) {
            const memberGroupType = groupTypeInfo(member);
            if (!memberGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group has an invalid or unsupported groupType.'), changed: false };
            if (!groupScopeAllowsMember(parentGroupType.scope, memberGroupType.scope)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group scope is not permitted by the target Group scope.'), changed: false };
            }
          }
          const existingLink = Object.values(groupReplica.linkedValues).find(link =>
            link.kind === 'member' && link.sourceObjectId === group.id && link.targetObjectId === member.id
          );
          if (membershipRequest.operation === 'group.member.add') {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already a member through primaryGroupID; a duplicate member link is not created.'), changed: false };
            }
            if (existingLink) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already present in the Group member link.'), changed: false };
            if (memberIsGroup && wouldCreateGroupCycle(groupReplica, group.id, member.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Adding this nested Group would create a membership cycle or exceed the maximum nesting depth.'), changed: false };
            }
            const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
              .filter(replica => replica.domainControllerId === writer.dc.id)
              .map(replica => replica.highestCommittedUsn)) };
            addLinkedValue(groupReplica, groupReplica.partitionId, groupReplica.invocationId, allocator, group.id, member.id, 'member');
            synchronizeDirectoryUsn(current, writer.dc.id, allocator);
            current.runtimeState.directoryRevision += 1;
            current.metadata.runtimeRevision += 1;
            const link = Object.values(groupReplica.linkedValues).find(candidate =>
              candidate.kind === 'member' && candidate.sourceObjectId === group.id && candidate.targetObjectId === member.id
            )!;
            appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.added', {
              groupId: group.id, memberId: member.id, linkedValueId: link.id
            }, writer.dc.id);
            return {
              value: { ok: true, result: { groupId: group.id, memberId: member.id, linkedValueId: link.id }, directoryRevision: current.runtimeState.directoryRevision },
              changed: true
            };
          }
          if (!existingLink) {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The member belongs to this Group through primaryGroupID. Change its primary Group before removing that membership.'), changed: false };
            }
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested member link does not exist.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          delete groupReplica.linkedValues[existingLink.id];
          allocator.value += 1;
          groupReplica.highestCommittedUsn = allocator.value;
          groupReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.removed', {
            groupId: group.id, memberId: member.id, linkedValueId: existingLink.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: { groupId: group.id, memberId: member.id, removedLinkedValueId: existingLink.id }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group membership change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.primary-group.set') {
      const primaryGroupArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== primaryGroupArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: primaryGroupArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const objectReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.objectId]);
          const object = objectReplica?.objects[primaryGroupArguments.objectId];
          if (!objectReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target User or Computer does not exist.'), changed: false };
          }
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.groupId]);
          const group = groupReplica?.objects[primaryGroupArguments.groupId];
          if (!groupReplica || !group || groupReplica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The primary Group must exist in the same Domain Naming Context.'), changed: false };
          }
          if (!isUserOrComputer(object)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID can only be assigned to a User or Computer object.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The primary Group must be a live Group object.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, objectReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const primaryGroupPermission = checkAccess(current, objectReplica, object, DirectoryAccessMask.WriteProperty);
          if (!primaryGroupPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the User or Computer.', primaryGroupPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const groupType = groupTypeInfo(group);
          const groupRid = groupRidForDomain(group, writer.domain.domainSid);
          if (!groupType || groupType.scope !== 'global' || !groupType.securityEnabled || groupRid == null) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A primary Group must be a security-enabled Global Group in the same Domain.'), changed: false };
          }
          const previousPrimaryGroupId = primaryGroupIdOf(object);
          if (previousPrimaryGroupId === groupRid) {
            return { value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          object.attributes.primaryGroupID = integerValue(groupRid);
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          const metadataKey = object.id + ':primarygroupid';
          const previous = objectReplica.attributeReplicationMetadata[metadataKey];
          objectReplica.attributeReplicationMetadata[metadataKey] = {
            objectId: object.id,
            attributeName: 'primaryGroupID',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: this.now(),
            originatingInvocationId: objectReplica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          objectReplica.highestCommittedUsn = allocator.value;
          objectReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.primary-group.changed', {
            objectId: object.id, previousPrimaryGroupId, primaryGroupId: groupRid, groupId: group.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The primary Group change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.ace.add'
      || parsed.data.operation === 'security-descriptor.ace.remove'
      || parsed.data.operation === 'security-descriptor.control-flags.set'
      || parsed.data.operation === 'security-descriptor.owner.take') {
      const aclRequest = parsed.data;
      const objectId = aclRequest.arguments.objectId;
      const expectedRevision = aclRequest.arguments.expectedRevision;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const replica = Object.values(current.runtimeState.directoryReplicas)
            .find(candidate => !!candidate.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== replica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? replica.securityDescriptors[object.securityDescriptorId]
            : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.'), changed: false };
          const takingOwnership = aclRequest.operation === 'security-descriptor.owner.take';
          // This operation deliberately has no target SID parameter. WinLab
          // does not model owner-enabled group attributes or restore privilege.
          if (takingOwnership && !authContext) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
          }
          const aclPermission = checkAccess(current, replica, object,
            takingOwnership ? DirectoryAccessMask.WriteOwner : DirectoryAccessMask.WriteDacl);
          if (!aclPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              takingOwnership ? 'The authenticated principal lacks WRITE_OWNER permission on this object.'
                : 'The authenticated principal lacks WRITE_DAC permission on this object.',
              aclPermission.result as unknown as Record<string, unknown>), changed: false };
          }

          let eventType: string;
          let eventPayload: Record<string, unknown>;
          if (aclRequest.operation === 'security-descriptor.owner.take') {
            if (!authContext || !authContext.principalSid) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
            }
            const previousOwnerSid = descriptor.ownerSid;
            const ownerSid = authContext.principalSid;
            if (previousOwnerSid?.toUpperCase() === ownerSid.toUpperCase()) {
              return { value: { ok: true, result: canReadDescriptor(current, replica, object)
                ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true },
                directoryRevision: current.runtimeState.directoryRevision }, changed: false };
            }
            descriptor.ownerSid = ownerSid;
            eventType = 'directory.security-descriptor.owner.changed';
            eventPayload = { objectId, previousOwnerSid: previousOwnerSid || null, ownerSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.add') {
            const args = aclRequest.arguments;
            if (args.section === 'dacl' && args.ace.aceType === 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Audit ACEs belong in the SACL, not the DACL.'), changed: false };
            }
            if (args.section === 'sacl' && args.ace.aceType !== 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The SACL accepts audit ACEs only.'), changed: false };
            }
            if (args.section === 'sacl' && !descriptor.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT must be enabled before adding an audit ACE.'), changed: false };
            }
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const index = args.index ?? entries.length;
            if (index > entries.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The ACE insertion index is outside the explicit ACL.'), changed: false };
            }
            entries.splice(index, 0, args.ace);
            eventType = 'directory.security-descriptor.ace.added';
            eventPayload = { objectId, section: args.section, index, aceType: args.ace.aceType, trusteeSid: args.ace.trusteeSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.remove') {
            const args = aclRequest.arguments;
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const ace = entries[args.index];
            if (!ace) return { value: failure('DIRECTORY_NOT_FOUND', 'The requested explicit ACE index does not exist.'), changed: false };
            if (ace.inherited) return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Inherited ACEs are projections and cannot be removed from the persisted Security Descriptor.'), changed: false };
            entries.splice(args.index, 1);
            eventType = 'directory.security-descriptor.ace.removed';
            eventPayload = { objectId, section: args.section, index: args.index, aceType: ace.aceType, trusteeSid: ace.trusteeSid };
          } else {
            const args = aclRequest.arguments;
            const saclFlagsChanged = ['SACL_PRESENT', 'SACL_PROTECTED'].some(flag =>
              args.controlFlags.includes(flag as typeof args.controlFlags[number]) !== descriptor.controlFlags.includes(flag));
            if (saclFlagsChanged && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Changing SACL control flags requires SeSecurityPrivilege.'), changed: false };
            }
            if (!args.controlFlags.includes('DACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'DACL_PRESENT is required; a null DACL is not supported.'), changed: false };
            }
            if (args.controlFlags.includes('SACL_PROTECTED') && !args.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PROTECTED requires SACL_PRESENT.'), changed: false };
            }
            if (!args.controlFlags.includes('SACL_PRESENT') && descriptor.sacl.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT cannot be removed while explicit audit ACEs remain.'), changed: false };
            }
            descriptor.controlFlags = [...args.controlFlags];
            eventType = 'directory.security-descriptor.control-flags.updated';
            eventPayload = { objectId, controlFlags: [...args.controlFlags] };
          }

          descriptor.revision += 1;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(candidate => candidate.domainControllerId === writer.dc.id)
            .map(candidate => candidate.highestCommittedUsn)) };
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          replica.highestCommittedUsn = allocator.value;
          replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            ...eventPayload,
            securityDescriptorId: descriptor.id,
            securityDescriptorRevision: descriptor.revision
          }, writer.dc.id);
          return {
            value: { ok: true, result: canReadDescriptor(current, replica, object)
              ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Security Descriptor change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.rename'
      || parsed.data.operation === 'object.move'
      || parsed.data.operation === 'object.delete'
      || parsed.data.operation === 'object.restore') {
      const mutation = parsed.data;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const expectedRevision = mutation.arguments.expectedRevision;
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[mutation.arguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const object = located.object;
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          if (object.namingContextRoot || isProtectedDirectoryObject(object) || isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The selected Directory Object is protected from this operation.'), changed: false };
          }
          const replica = located.replica;
          const subtree = collectDirectorySubtree(replica, object.id);
          const subtreeIds = new Set(subtree.map(item => item.id));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(item => item.domainControllerId === writer.dc.id)
            .map(item => item.highestCommittedUsn)) };
          const now = this.now();
          const structuralClass = getStructuralDirectoryClass(object);
          const objectClassGuid = structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;

          if (mutation.operation === 'object.rename') {
            const permissionParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deletePermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const createPermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!deletePermission.granted || !createPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Renaming requires Delete Child and Create Child permissions on the parent object.'), changed: false };
            }
            const rdnValue = mutation.arguments.rdnValue.trim();
            if (!rdnValue || hasInvalidRdnControlCharacters(rdnValue)) {
              return { value: failure('DIRECTORY_INVALID_DN', 'The new RDN contains invalid control characters.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(rdnValue)
              + (object.parentId ? ',' + replica.objects[object.parentId].distinguishedName : '');
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The new distinguished name is already in use.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            updateDirectorySubtreeDns(replica, subtree, object, parent, rdnValue, allocator, now);
          } else if (mutation.operation === 'object.move') {
            const oldParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const oldParentPermission = oldParent ? checkAccess(current, replica, oldParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const parent = replica.objects[mutation.arguments.newParentId];
            const newParentPermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!oldParentPermission.granted || !newParentPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Moving an object requires Delete Child on its current parent and Create Child on its destination.'), changed: false };
            }
            if (!parent || parent.lifecycle !== 'live' || !isDirectoryContainer(parent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination must be a live container in the same Naming Context.'), changed: false };
            }
            if (!structuralClass) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Move is not implemented for this Directory Object class.'), changed: false };
            }
            if (!DIRECTORY_CLASS_CATALOG[structuralClass].systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination is not an allowed superior for the ' + structuralClass + ' object class.'), changed: false };
            }
            if (subtreeIds.has(parent.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Directory Object cannot be moved into its own subtree.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue) + ',' + parent.distinguishedName;
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The destination already contains an object with this distinguished name.'), changed: false };
            }
            updateDirectorySubtreeDns(replica, subtree, object, parent, null, allocator, now);
          } else if (mutation.operation === 'object.delete') {
            const parent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deleteChild = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const deleteObject = checkAccess(current, replica, object, DirectoryAccessMask.Delete);
            if (!deleteChild.granted && !deleteObject.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Deleting an object requires Delete Child on its parent or Delete permission on the object.'), changed: false };
            }
            if (subtree.length > 1) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'A container with live child objects cannot be tombstoned until its children are moved or deleted.'), changed: false };
            }
            for (const [linkId, link] of Object.entries(replica.linkedValues)) {
              if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
                delete replica.linkedValues[linkId];
                allocator.value += 1;
              }
            }
            object.lifecycle = 'deleted';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          } else {
            if (object.lifecycle !== 'deleted') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Only a tombstoned Directory Object can be restored.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            const restorePermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!restorePermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Restoring an object requires Create Child permission on its original parent.'), changed: false };
            }
            if (object.parentId && (!parent || parent.lifecycle !== 'live')) {
              return { value: failure('DIRECTORY_NOT_FOUND', 'The original parent container is no longer available.'), changed: false };
            }
            if (directoryDnConflict(replica, object.distinguishedName, new Set([object.id]))) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The original distinguished name has been reused.'), changed: false };
            }
            const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, object.attributes, object.id);
            if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
            object.lifecycle = 'live';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          }
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.object.' + mutation.operation.split('.')[1], {
            objectId: object.id,
            partitionId: object.partitionId,
            distinguishedName: object.distinguishedName,
            affectedObjectIds: subtree.map(item => item.id)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'dc.dns.register') {
      const args = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current =>
          registerDirectoryDns(current, callerMachineId, runtimeId, args.domainControllerId,
            args.expectedRevision, this.now(), correlationId));
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'Directory DNS registration failed.');
      }
    }

    if (parsed.data.operation === 'dc.activate') {
      const activationArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const dc = current.runtimeState.domainControllers[activationArguments.domainControllerId];
          if (!dc) return { value: failure('DIRECTORY_DC_NOT_FOUND', 'The selected Domain Controller does not exist.'), changed: false };
          if (dc.machineId !== callerMachineId) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Only the Domain Controller Machine can activate its own NTDS Service.'), changed: false };
          const facts = current.runtimeState.machineCapabilities[callerMachineId];
          if (!facts || facts.runtimeId !== runtimeId) return { value: failure('DIRECTORY_RUNTIME_MISMATCH', 'The latest Machine Capability Snapshot belongs to another Runtime.'), changed: false };
          if (!facts.installedRoles.includes('AD-Domain-Services')) return { value: failure('DIRECTORY_ADDS_ROLE_NOT_INSTALLED', 'The Active Directory Domain Services role is no longer installed.'), changed: false };
          if (current.runtimeState.machines[callerMachineId]?.powerState !== 'running') return { value: failure('DIRECTORY_MACHINE_NOT_READY', 'The Domain Controller Machine must remain powered on during activation.'), changed: false };
          if (facts.windowsServices.NTDS !== 'running') return { value: failure('DIRECTORY_NTDS_NOT_RUNNING', 'The Runtime has not reported the NTDS Service as running.'), changed: false };
          if (dc.promotionState === 'active' && dc.ntdsServiceState === 'running') {
            return { value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          dc.promotionState = 'active';
          dc.ntdsServiceState = 'running';
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.dc.activated', {
            domainControllerId: dc.id,
            machineId: callerMachineId
          }, dc.id);
          return {
            value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Domain Controller activation could not be persisted.');
      }
    }

    try {
      const lab = await this.repository.getLab(labId);
      if (!lab.blueprint.machines[callerMachineId]) return failure('DIRECTORY_MACHINE_NOT_FOUND', 'The caller Machine does not exist in this Lab.');
      if (authContext && !isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
      }
      const request = parsed.data;
      switch (request.operation) {
        case 'forest.get': {
          const forestId = request.arguments.forestId || Object.keys(lab.runtimeState.forests)[0];
          const forest = forestId ? lab.runtimeState.forests[forestId] : undefined;
          return forest
            ? { ok: true, result: forest, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Forest was found in this Lab.');
        }
        case 'domain.get': {
          const domainId = request.arguments.domainId || Object.keys(lab.runtimeState.domains)[0];
          const domain = domainId ? lab.runtimeState.domains[domainId] : undefined;
          return domain
            ? { ok: true, result: domain, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Domain was found in this Lab.');
        }
        case 'partition.list': {
          const partitions = Object.values(lab.runtimeState.directoryPartitions)
            .filter(partition => !request.arguments.forestId || partition.forestId === request.arguments.forestId);
          return { ok: true, result: partitions, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'dc.list': {
          const domainControllers = Object.values(lab.runtimeState.domainControllers)
            .filter(dc => !request.arguments.domainId || dc.domainId === request.arguments.domainId);
          return { ok: true, result: domainControllers, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'replica.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            .map(replica => ({
              id: replica.id,
              partitionId: replica.partitionId,
              domainControllerId: replica.domainControllerId,
              mode: replica.mode,
              objectCount: Object.keys(replica.objects).length,
              revision: replica.revision,
              highestCommittedUsn: replica.highestCommittedUsn
            }));
          return { ok: true, result: replicas, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'gpo.gpt.read': {
          const args = request.arguments;
          const callerDc = Object.values(lab.runtimeState.domainControllers).find(candidate =>
            candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
          if (!callerDc) return failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy reads require an active Domain Controller Runtime.');
          const callerDomain = lab.runtimeState.domains[callerDc.domainId];
          if (!callerDomain) return failure('DIRECTORY_PARTITION_NOT_FOUND', 'The caller Domain Controller has no active Domain.');
          const reader = findDirectoryReader(lab, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!reader.ok) return { ok: false, error: reader.error };
          const gpo = reader.replica.objects[args.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist on the active Domain Controller.');
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; Group Policy protocol processing must deny this GPO.');
          }
          const visible = projectReadableObject(lab, reader.replica, gpo);
          if (!visible) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires Read access to the Group Policy Container.');
          }
          const visibleVersion = visible.attributes.versionNumber?.find(value => value.type === 'integer');
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const gpcVersion = versionAttribute?.value;
          if (!visibleVersion || typeof gpcVersion !== 'number' || !Number.isInteger(gpcVersion)
            || gpcVersion < 0 || gpcVersion > 0xffffffff || visibleVersion.value !== gpcVersion) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires permission to read the GPC versionNumber attribute.');
          }
          const sysvol = lab.runtimeState.sysvolReplicas[reader.dc.id];
          if (!sysvol) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The active Domain Controller has no SYSVOL Replica.');
          const guid = gpo.objectGuid.toUpperCase();
          const prefix = 'Policies/{' + guid + '}/';
          const gptIniPath = prefix + 'GPT.INI';
          const gptIniFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === gptIniPath.toLowerCase());
          if (gptIniFiles.length !== 1 || gptIniFiles[0].contentRef || typeof gptIniFiles[0].contentBase64 !== 'string') {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO GPT.INI file is missing, duplicated or unavailable for reading.');
          }
          const gptIniContent = decodeBase64Utf8(gptIniFiles[0].contentBase64);
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          const gptIniVersion = iniMatch ? Number(iniMatch[1]) : NaN;
          if (!Number.isSafeInteger(gptIniVersion) || gptIniVersion !== gpcVersion || gptIniFiles[0].version !== gpcVersion) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy data cannot be read safely.');
          }
          const policyPath = prefix + (args.category === 'user' ? 'User' : 'Machine') + '/Registry.pol';
          const policyFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === policyPath.toLowerCase());
          if (policyFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate Registry.pol paths with different casing.');
          }
          const policyFile = policyFiles[0];
          if (policyFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The Registry.pol content is stored in an external content reference that this Host cannot materialize.');
          }
          if (policyFile) {
            const policyBytes = typeof policyFile.contentBase64 === 'string'
              ? decodeBase64Bytes(policyFile.contentBase64) : null;
            if (!policyBytes) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol content is missing or is not canonical Base64.');
            }
            if (!isValidRegistryPolicyFile(policyBytes)) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol file does not conform to the MS-GPREG version 1 message syntax.');
            }
          }
          const policyEntries = policyFile && typeof policyFile.contentBase64 === 'string'
            ? decodeRegistryPolicyBase64(policyFile.contentBase64) : [];
          const securityTemplatePath = prefix + 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
          const securityTemplateFiles = args.category === 'computer'
            ? Object.values(sysvol.files).filter(file => file.path.toLowerCase() === securityTemplatePath.toLowerCase()) : [];
          if (securityTemplateFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate GptTmpl.inf paths with different casing.');
          }
          const securityTemplateFile = securityTemplateFiles[0];
          if (securityTemplateFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The GptTmpl.inf content is stored in an external content reference that this Host cannot materialize.');
          }
          const securityTemplateEntries = securityTemplateFile
            ? typeof securityTemplateFile.contentBase64 === 'string'
              ? decodeSecurityTemplateBase64(securityTemplateFile.contentBase64)
              : (() => { throw new Error('GptTmpl.inf content is missing or is not canonical Base64.'); })()
            : [];
          return {
            ok: true,
            result: {
              object: visible,
              domainControllerId: reader.dc.id,
              category: args.category,
              path: policyFile?.path || policyPath,
              exists: !!policyFile,
              contentBase64: policyFile?.contentBase64 ?? null,
              policyEntries,
              securityTemplatePath: securityTemplateFile?.path || securityTemplatePath,
              securityTemplateExists: !!securityTemplateFile,
              securityTemplateEntries,
              securityTemplateFileVersion: securityTemplateFile?.version ?? null,
              fileVersion: policyFile?.version ?? null,
              modifiedAt: policyFile?.modifiedAt ?? null,
              gpcVersion,
              gptIniVersion,
              gptIniPath,
              sysvolReplicaVersion: sysvol.version
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.process': {
          const args = request.arguments;
          // Reuse the authoritative target-token, scope, inheritance and ACL evaluation.
          const effective = await this.execute(labId, callerMachineId, runtimeId, 'gpo.effective', {
            targetObjectId: args.targetObjectId,
            category: args.category,
            domainControllerId: args.domainControllerId
          }, correlationId + ':effective', authContext);
          if (!effective.ok) return effective;
          const effectiveResult = effective.result as {
            targetObjectId: string;
            targetDomainControllerId: string;
            category: 'user' | 'computer';
            scopeChain: Array<{ objectId: string }>;
            appliedGpos: Array<{ gpoObject: DirectoryObjectRecord; applicationOrder: number; scopeObjectId: string; linkOrder: number; enforced: boolean }>;
            ignoredGpos: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }>;
          };
          const policySources: Array<{
            gpoObjectId: string;
            displayName: string;
            applicationOrder: number;
            enforced: boolean;
            scopeOrder: number;
            linkOrder: number;
            entries: ReturnType<typeof decodeRegistryPolicyBase64>;
            securityEntries: ReturnType<typeof decodeSecurityTemplateBase64>;
          }> = [];
          for (const applied of effectiveResult.appliedGpos) {
            const read = await this.execute(labId, callerMachineId, runtimeId, 'gpo.gpt.read', {
              gpoObjectId: applied.gpoObject.id,
              category: args.category
            }, correlationId + ':gpt:' + applied.gpoObject.id);
            if (!read.ok) return read;
            const gpt = read.result as {
              exists: boolean; contentBase64: string | null; domainControllerId: string;
              securityTemplateEntries?: ReturnType<typeof decodeSecurityTemplateBase64>;
            };
            if (gpt.domainControllerId !== effectiveResult.targetDomainControllerId) {
              return failure('DIRECTORY_REPLICA_UNAVAILABLE',
                'The GPO scope result and SYSVOL policy data were read from different Domain Controller replicas.');
            }
            const displayName = applied.gpoObject.attributes.displayName?.find(value => value.type === 'string')?.value
              || applied.gpoObject.objectGuid;
            policySources.push({
              gpoObjectId: applied.gpoObject.id,
              displayName,
              applicationOrder: applied.applicationOrder,
              enforced: applied.enforced,
              scopeOrder: effectiveResult.scopeChain.findIndex(scope => scope.objectId === applied.scopeObjectId),
              linkOrder: applied.linkOrder,
              entries: gpt.exists && gpt.contentBase64 ? decodeRegistryPolicyBase64(gpt.contentBase64) : [],
              securityEntries: gpt.securityTemplateEntries || []
            });
          }
          const merged = mergeRegistryPolicyEntries(policySources);
          const resultantSecurityTemplate = mergeSecurityTemplateEntries(policySources.map(source => ({
            gpoObjectId: source.gpoObjectId, displayName: source.displayName,
            applicationOrder: source.applicationOrder, enforced: source.enforced,
            scopeOrder: source.scopeOrder, linkOrder: source.linkOrder,
            entries: source.securityEntries
          })));
          return {
            ok: true,
            result: {
              targetObjectId: effectiveResult.targetObjectId,
              targetDomainControllerId: effectiveResult.targetDomainControllerId,
              category: effectiveResult.category,
              appliedGpos: policySources.map(({ entries, securityEntries, ...source }) => ({
                ...source,
                registryPolicyEntryCount: entries.length
              })),
              ignoredGpos: effectiveResult.ignoredGpos,
              resultantPolicy: merged.values,
              resultantSecurityTemplate,
              deletedValues: merged.deletedValues,
              unsupportedDirectives: merged.unsupportedDirectives
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.effective': {
          const target = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId
              || replica.domainControllerId === request.arguments.domainControllerId)
            .flatMap(replica => Object.values(replica.objects).map(object => ({ replica, object })))
            .find(entry => entry.object.id === request.arguments.targetObjectId);
          if (!target || target.object.lifecycle !== 'live') {
            return failure('DIRECTORY_NOT_FOUND', 'The Group Policy target object does not exist.');
          }
          const targetClasses = target.object.objectClasses.map(name => name.toLowerCase());
          const isComputer = targetClasses.includes('computer');
          const isUser = targetClasses.includes('user') && !isComputer;
          if ((request.arguments.category === 'computer' && !isComputer)
            || (request.arguments.category === 'user' && !isUser)) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The requested policy category does not match the target object class.');
          }
          if (lab.runtimeState.directoryPartitions[target.replica.partitionId]?.kind !== 'domain') {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'Group Policy scope resolution is currently supported for domain naming contexts only.');
          }
          const scopes: typeof target.object[] = [];
          const visited = new Set<string>([target.object.id]);
          let parentId = target.object.parentId;
          while (parentId) {
            if (visited.has(parentId)) return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain contains a cycle.');
            visited.add(parentId);
            const parent = target.replica.objects[parentId];
            if (!parent || parent.lifecycle !== 'live') return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain references a missing or deleted object.');
            const parentClasses = parent.objectClasses.map(name => name.toLowerCase());
            if (parentClasses.includes('domaindns') || parentClasses.includes('organizationalunit')) {
              scopes.push(parent);
            }
            parentId = parent.parentId;
            if (visited.size > 257) return failure('DIRECTORY_NOT_SUPPORTED',
              'The Group Policy target parent chain exceeds the supported depth limit.');
          }
          scopes.reverse();
          if (!scopes.some(scope => scope.objectClasses.some(name => name.toLowerCase() === 'domaindns'))) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target is not beneath a Domain scope.');
          }
          const targetDomain = Object.values(lab.runtimeState.domains)
            .find(domain => domain.namingContextPartitionId === target.replica.partitionId);
          if (!targetDomain || !target.object.objectSid) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target must have a valid domain SID and objectSid.');
          }
          // Build the target principal's security token from this DC replica,
          // never from the administrator who happens to be querying GPMC.
          const targetTokenSids = new Set<string>([
            'S-1-1-0',       // Everyone
            'S-1-5-11'       // Authenticated Users
          ]);
          targetTokenSids.add(target.object.objectSid.toUpperCase());
          if (request.arguments.category === 'user') targetTokenSids.add('S-1-5-4'); // Interactive
          const targetMemberships = listObjectMemberOfGroups(
            target.replica, target.object, targetDomain.domainSid, true);
          for (const membership of targetMemberships) {
            const groupType = groupTypeInfo(membership.group);
            if (groupType?.securityEnabled && membership.group.objectSid) {
              targetTokenSids.add(membership.group.objectSid.toUpperCase());
            }
          }
          // Primary-group membership is not represented by a member link.
          // Resolve it explicitly so computer accounts include Domain Computers
          // and users include their configured primary security group.
          const targetPrimaryGroupRid = primaryGroupIdOf(target.object);
          if (targetPrimaryGroupRid != null) {
            const primaryGroup = findPrimaryGroupByRid(
              target.replica, targetDomain.domainSid, targetPrimaryGroupRid);
            // primaryGroupID is validated on write to reference a
            // security-enabled Global Group, so its SID belongs in the token.
            if (primaryGroup?.objectSid) {
              targetTokenSids.add(primaryGroup.objectSid.toUpperCase());
            }
          }
          const targetToken = [...targetTokenSids].sort();
          const effective: Array<{
            gpoObject: DirectoryObjectRecord;
            scopeObject: DirectoryObjectRecord;
            linkOrder: number;
            linkOptions: number;
            enforced: boolean;
            precedence: number;
          }> = [];
          const ignored: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }> = [];
          for (const scope of scopes) {
            const options = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
            if (typeof options !== 'number' || !Number.isInteger(options) || options < 0 || options > 0xffffffff) {
              return failure('DIRECTORY_SCHEMA_VIOLATION',
                'A Group Policy scope has an invalid gPOptions attribute.');
            }
            if ((options & 1) !== 0) {
              const blockedLinks = effective.filter(entry => !entry.enforced);
              for (const entry of blockedLinks) {
                ignored.push({
                  gpoObjectId: entry.gpoObject.id,
                  scopeObjectId: entry.scopeObject.id,
                  reason: 'blocked-by-inheritance'
                });
              }
              for (let index = effective.length - 1; index >= 0; index -= 1) {
                if (!effective[index].enforced) effective.splice(index, 1);
              }
            }
            const links = Object.values(target.replica.linkedValues)
              .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
              .sort((a, b) => (b.order || 1) - (a.order || 1));
            for (const link of links) {
              const linkOptions = link.options || 0;
              if ((linkOptions & 1) !== 0) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'link-disabled' });
                continue;
              }
              const gpo = target.replica.objects[link.targetObjectId];
              if (!gpo || gpo.lifecycle !== 'live'
                || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'gpo-unavailable' });
                continue;
              }
              const flags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value ?? 0;
              if (typeof flags !== 'number' || !Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
                return failure('DIRECTORY_SCHEMA_VIOLATION', 'A linked GPO has an invalid flags attribute.');
              }
              const categoryDisabled = request.arguments.category === 'user'
                ? (flags & 1) !== 0 : (flags & 2) !== 0;
              if (categoryDisabled) {
                ignored.push({
                  gpoObjectId: gpo.id, scopeObjectId: scope.id,
                  reason: request.arguments.category + '-configuration-disabled'
                });
                continue;
              }
              const functionalityVersion = gpo.attributes.gPCFunctionalityVersion
                ?.find(value => value.type === 'integer')?.value;
              if (functionalityVersion !== 2) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'unsupported-gpo-functionality' });
                continue;
              }
              const descriptor = gpo.securityDescriptorId
                ? target.replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
              if (!descriptor) {
                return failure('DIRECTORY_SCHEMA_VIOLATION',
                  'A linked GPO has no Security Descriptor; security filtering cannot be evaluated safely.');
              }
              const readAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.GenericRead
              });
              if (!readAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-read' });
                continue;
              }
              const applyAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.ControlAccess,
                objectTypeGuid: 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
              });
              if (!applyAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-apply' });
                continue;
              }
              const visible = projectReadableObject(lab, target.replica, gpo);
              if (!visible) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'query-principal-cannot-read' });
                continue;
              }
              effective.push({
                gpoObject: visible,
                scopeObject: scope,
                linkOrder: link.order || 1,
                linkOptions,
                enforced: (linkOptions & 2) !== 0,
                precedence: effective.length + 1
              });
            }
          }
          return {
            ok: true,
            result: {
              targetObjectId: target.object.id,
              targetDomainControllerId: target.replica.domainControllerId,
              category: request.arguments.category,
              scopeChain: scopes.map(scope => ({
                objectId: scope.id,
                distinguishedName: scope.distinguishedName,
                objectClass: scope.objectClasses.find(name =>
                  ['domainDNS', 'organizationalUnit'].includes(name)) || 'unknown',
                gPOptions: scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0,
                blockInheritance: ((scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0) & 1) !== 0
              })),
              appliedGpos: effective.map((entry, index) => ({
                gpoObject: entry.gpoObject,
                scopeObjectId: entry.scopeObject.id,
                scopeDistinguishedName: entry.scopeObject.distinguishedName,
                linkOrder: entry.linkOrder,
                linkOptions: entry.linkOptions,
                enforced: entry.enforced,
                applicationOrder: index + 1
              })),
              ignoredGpos: ignored
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
            (!request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            && lab.runtimeState.directoryPartitions[replica.partitionId]?.kind === 'domain');
          const inventory = [];
          for (const replica of replicas) {
            const sysvol = lab.runtimeState.sysvolReplicas[replica.domainControllerId];
            const gpcs = Object.values(replica.objects).filter(object =>
              object.lifecycle === 'live' && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer'));
            for (const object of gpcs) {
              const visible = projectReadableObject(lab, replica, object);
              if (!visible) continue;
              const links = Object.values(replica.linkedValues)
                .filter(link => link.kind === 'gpo-link' && link.targetObjectId === object.id)
                .map(link => {
                  const scope = replica.objects[link.sourceObjectId];
                  const projectedScope = scope ? projectReadableObject(lab, replica, scope) : null;
                  return projectedScope ? {
                    sourceObject: projectedScope,
                    order: link.order || 1,
                    options: link.options || 0,
                    version: link.version
                  } : null;
                }).filter((link): link is NonNullable<typeof link> => link !== null)
                .sort((a, b) => a.order - b.order);
              const guid = object.objectGuid.toUpperCase();
              const prefix = 'Policies/{' + guid + '}/';
              const files = Object.values(sysvol?.files || {}).filter(file =>
                file.path.toLowerCase().startsWith(prefix.toLowerCase()))
                .map(file => ({
                  path: file.path,
                  version: file.version,
                  modifiedAt: file.modifiedAt
                })).sort((a, b) => a.path.localeCompare(b.path));
              inventory.push({
                domainControllerId: replica.domainControllerId,
                partitionId: replica.partitionId,
                object: visible,
                links,
                sysvolFiles: files,
                sysvolReplicaVersion: sysvol?.version ?? null
              });
            }
          }
          return { ok: true, result: inventory, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'security-descriptor.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          return descriptor
            ? { ok: true, result: visibleDescriptor(descriptor), directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
        }
        case 'security-descriptor.effective.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const inheritedDacl = computeInheritedAces(replica, object, 'dacl');
          if (!inheritedDacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedDacl.message);
          const inheritedSacl = canReadSacl() ? computeInheritedAces(replica, object, 'sacl') : { ok: true as const, aces: [] };
          if (!inheritedSacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedSacl.message);
          return {
            ok: true,
            result: {
              objectId,
              explicit: visibleDescriptor(descriptor),
              inherited: { dacl: inheritedDacl.aces, sacl: inheritedSacl.aces },
              effective: {
                ...visibleDescriptor(descriptor),
                dacl: [...descriptor.dacl, ...inheritedDacl.aces],
                sacl: canReadSacl() ? [...descriptor.sacl, ...inheritedSacl.aces] : []
              },
              ...(authContext ? { saclReadable: canReadSacl() } : {})
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.class.list': {
          return { ok: true, result: Object.values(DIRECTORY_CLASS_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.class.get': {
          const definition = DIRECTORY_CLASS_CATALOG[request.arguments.objectClass];
          return {
            ok: true,
            result: { ...definition, attributes: definition.mayContain.map(name => DIRECTORY_ATTRIBUTE_CATALOG[name]) },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.attribute.list': {
          return { ok: true, result: Object.values(DIRECTORY_ATTRIBUTE_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.attribute.get': {
          const definition = DIRECTORY_ATTRIBUTE_CATALOG[request.arguments.attribute];
          return definition
            ? { ok: true, result: definition, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested Schema Attribute was not found.');
        }
        case 'group.members.list': {
          const groupId = request.arguments.groupId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[groupId]);
          const group = replica?.objects[groupId];
          if (!replica || !group || group.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Group does not exist.');
          if (!group.objectClasses.includes('group')) return failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected Directory Object is not a Group.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Group membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, group, 'member')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading Group membership requires Read Property on member.');
          const members = listGroupMembers(replica, group, domain.domainSid, request.arguments.recursive);
          const visibleMembers: GroupMemberProjection[] = [];
          for (const member of members) {
            const projected = projectReadableObject(lab, replica, member.object);
            const pathsReadable = member.viaGroupIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'member');
            });
            if (!projected || !pathsReadable || (member.membershipTypes.includes('primary-group')
              && !canReadAttribute(lab, replica, member.object, 'primaryGroupID'))) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleMembers.push({ ...member, object: projected });
          }
          return { ok: true, result: { groupId, recursive: request.arguments.recursive, members: visibleMembers }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.memberof.list': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, object, 'memberof')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading reverse membership requires Read Property on memberOf.');
          const groups = listObjectMemberOfGroups(replica, object, domain.domainSid, request.arguments.recursive);
          const visibleGroups: MemberOfProjection[] = [];
          for (const membership of groups) {
            const projected = projectReadableObject(lab, replica, membership.group);
            const pathsReadable = membership.viaObjectIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'memberof')
                && (!membership.membershipTypes.includes('primary-group') || !isUserOrComputer(source)
                  || canReadAttribute(lab, replica, source, 'primaryGroupID'));
            });
            if (!projected || !pathsReadable || !canReadMembership(lab, replica, membership.group, 'member')) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleGroups.push({ ...membership, group: projected });
          }
          return { ok: true, result: { objectId, recursive: request.arguments.recursive, groups: visibleGroups }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.get': {
          const lookup = request.arguments;
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !lookup.partitionId || replica.partitionId === lookup.partitionId);
          const matches = replicas.flatMap(replica => Object.values(replica.objects)
            .filter(object => {
              if (lookup.objectId) return object.id === lookup.objectId;
              if (lookup.objectGuid) return object.objectGuid.toLowerCase() === lookup.objectGuid.toLowerCase();
              if (lookup.objectSid) return object.objectSid?.toLowerCase() === lookup.objectSid.toLowerCase();
              return object.distinguishedName.toLowerCase() === lookup.distinguishedName?.toLowerCase();
            })
            .map(object => projectReadableObject(lab, replica, object))
            .filter((object): object is DirectoryObjectRecord => object !== null));
          if (!matches.length) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.');
          if (matches.length > 1) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object identifier is ambiguous across Naming Contexts.');
          return { ok: true, result: matches[0], directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.search': {
          const search = request.arguments;
          if (search.filter) {
            const unsupportedAttribute = (() => {
              const visit = (filter: any): string | null => {
                if (filter.op === 'and' || filter.op === 'or') {
                  for (const child of filter.filters) { const result = visit(child); if (result) return result; }
                  return null;
                }
                if (filter.op === 'not') return visit(filter.filter);
                const attribute = String(filter.attribute || '').toLowerCase();
                return DIRECTORY_FILTER_ATTRIBUTES.has(attribute) ? null : attribute;
              };
              return visit(search.filter);
            })();
            if (unsupportedAttribute) return failure('DIRECTORY_FILTER_INVALID', 'The filter uses an attribute that is not supported by the Directory Schema Catalog.', { attribute: unsupportedAttribute });
          }
          const filterAttributes = search.filter ? directoryFilterAttributeNames(search.filter) : [];
          if (authContext && filterAttributes.some(name => !DIRECTORY_IDENTITY_READ_FIELDS.has(name)
            && !(name in DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)
            && !Object.values(DIRECTORY_ATTRIBUTE_CATALOG).some(attribute => attribute.ldapDisplayName.toLowerCase() === name))) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated search supports identity fields, linked membership attributes and cataloged attributes only.');
          }
          const canReadFilterAttribute = (replica: DirectoryReplicaState, object: DirectoryObjectRecord, name: string): boolean => {
            if (name === 'member' || name === 'memberof') return canReadMembership(lab, replica, object, name);
            return canReadAttribute(lab, replica, object, name);
          };
          const candidates = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !search.partitionId || replica.partitionId === search.partitionId)
            .flatMap(replica => Object.values(replica.objects)
              .filter(object => object.lifecycle === 'live' && objectMatchesSearchScope(object, search.baseDn, search.scope))
              // Check all filter leaves before evaluating the expression, including
              // negation and disjunction, so hidden attributes are not searchable.
              .filter(object => filterAttributes.every(name => canReadFilterAttribute(replica, object, name)))
              .map(object => projectSearchObject(lab, replica, object,
                filterAttributes.filter(name => name === 'member' || name === 'memberof')))
              .filter((object): object is DirectoryObjectRecord => object !== null))
            .filter(object => !search.filter || matchesDirectoryFilter(object, search.filter))
            .sort((left, right) => left.distinguishedName.localeCompare(right.distinguishedName));
          const total = candidates.length;
          const objects = candidates.slice(search.offset, search.offset + search.pageSize);
          const nextOffset = search.offset + objects.length < total ? search.offset + objects.length : null;
          return {
            ok: true,
            result: { objects, total, offset: search.offset, pageSize: search.pageSize, nextOffset },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
      }
    } catch (cause) {
      return failure('DIRECTORY_NOT_FOUND', cause instanceof Error ? cause.message : 'The Lab could not be read.');
    }

    return failure('DIRECTORY_NOT_SUPPORTED', 'The requested Directory Engine operation is not implemented in this phase.', { operation });
  }
}).toLowerCase()
    || accountString('dNSHostName')?.toLowerCase() !== fqdn
    || accountUac == null || (accountUac & 0x1000) === 0 || (accountUac & 0x2) !== 0
    || accountInteger('primaryGroupID') !== 515
    || !sameMachineTrustReference(account.machineTrustRef, {
      ...membership.machineTrustRef, endpoint: 'dc'
    } as MachineTrustReference)
    || membership.machineTrustRef.pairId !== account.machineTrustRef?.pairId
    || membership.machineTrustRef.generation !== account.machineTrustRef?.generation) {
    return failure('DIRECTORY_DC_ACCOUNT_MISMATCH',
      'The joined Computer account, enabled workstation trust and member/DC machine-trust generation do not agree.');
  }

  const configurationReplica = Object.values(lab.runtimeState.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id
      && replica.partitionId === forest.configurationPartitionId && replica.mode === 'writable');
  const siteId = requestedSiteId || sourceDc.siteId;
  const site = siteId && configurationReplica?.objects[siteId];
  if (!configurationReplica || !site || site.lifecycle !== 'live' || !site.objectClasses.includes('site')) {
    return failure('DIRECTORY_SITE_NOT_FOUND', 'The selected Active Directory Site does not exist on the source Configuration Naming Context.');
  }

  const forestPartitions = Object.values(lab.runtimeState.directoryPartitions)
    .filter(partition => partition.forestId === forest.id);
  const replicationPlan = forestPartitions.map(partition => {
    const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
      item.domainControllerId === sourceDc.id && item.partitionId === partition.id && item.mode === 'writable');
    return replica ? {
      partitionId: partition.id,
      kind: partition.kind,
      namingContextDn: partition.namingContextDn,
      sourceReplicaId: replica.id,
      sourceUsn: replica.highestCommittedUsn
    } : null;
  });
  if (!forestPartitions.length || replicationPlan.some(item => item === null)) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE',
      'The source Domain Controller does not host every Naming Context required for writable replication.');
  }
  if (!lab.runtimeState.sysvolReplicas[sourceDc.id]) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source Domain Controller has no SYSVOL replica to seed the additional DC.');
  }
  const conflictingAccount = Object.values(domainReplica.objects).some(object =>
    object.id !== account.id && object.lifecycle === 'live' && object.objectClasses.includes('computer'
    ) && accountString.call({ attributes: object.attributes }, 'sAMAccountName')?.toLowerCase() === (computerName + '
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  request: Extract<DirectoryEngineRequest, { operation: 'forest.bootstrap' }>['arguments'],
  dsrmSecretRef: SecretRef,
  now: number,
  correlationId: string
): DirectoryEngineResult<unknown> {
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { ok: false, error: preflight };
  if (Object.keys(lab.runtimeState.forests).length || Object.keys(lab.runtimeState.domains).length || Object.keys(lab.runtimeState.domainControllers).length) {
    return failure('DIRECTORY_FOREST_EXISTS', 'This Lab already contains Forest or Domain Controller state. Multi-Forest bootstrap is not implemented in Directory Engine v1.');
  }

  const domainDnsName = normalizeDomainDnsName(request.domainDnsName);
  if (!domainDnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
  const netbiosName = normalizeNetbiosName(request.netbiosName);
  if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');

  const labels = domainDnsName.split('.');
  const domainDn = labels.map(label => 'DC=' + label).join(',');
  const configurationDn = 'CN=Configuration,' + domainDn;
  const schemaDn = 'CN=Schema,' + configurationDn;
  const forestId = makeId('forest');
  const domainId = makeId('domain');
  const schemaPartitionId = makeId('partition-schema');
  const configurationPartitionId = makeId('partition-configuration');
  const domainPartitionId = makeId('partition-domain');
  const domainControllerId = 'dc-' + callerMachineId;
  const invocationId = crypto.randomUUID();
  const domainSid = createDomainSid();
  const usnAllocator = { value: 0 };
  const functionalLevel = (request.functionalLevel || 'WindowsServer2025') as ForestState['functionalLevel'];

  const schemaReplica = createReplica(makeId('directory-replica'), schemaPartitionId, domainControllerId, invocationId);
  const configurationReplica = createReplica(makeId('directory-replica'), configurationPartitionId, domainControllerId, invocationId);
  const domainReplica = createReplica(makeId('directory-replica'), domainPartitionId, domainControllerId, invocationId);

  const schemaRoot = addObject(schemaReplica, schemaPartitionId, domainSid, now, usnAllocator, ['top', 'dMD'], 'CN', 'Schema', null, {
    name: stringValue('Schema')
  }, { rootDn: schemaDn });
  const configurationRoot = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'configuration'], 'CN', 'Configuration', null, {
    name: stringValue('Configuration')
  }, { rootDn: configurationDn });
  const domainRoot = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'domainDNS'], 'DC', labels[0], null, {
    dc: labels.map(label => ({ type: 'string' as const, value: label })),
    nETBIOSName: stringValue(netbiosName),
    name: stringValue(domainDnsName)
  }, { rootDn: domainDn, objectSid: domainSid });

  const schemaPartition: DirectoryPartitionState = {
    id: schemaPartitionId, forestId, kind: 'schema', namingContextDn: schemaDn, rootObjectId: schemaRoot.id
  };
  const configurationPartition: DirectoryPartitionState = {
    id: configurationPartitionId, forestId, kind: 'configuration', namingContextDn: configurationDn, rootObjectId: configurationRoot.id
  };
  const domainPartition: DirectoryPartitionState = {
    id: domainPartitionId, forestId, kind: 'domain', namingContextDn: domainDn, rootObjectId: domainRoot.id, domainId
  };

  const sites = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Sites', configurationRoot, {});
  const site = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'site'], 'CN', 'Default-First-Site-Name', sites, {
    name: stringValue('Default-First-Site-Name')
  });
  const servers = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Servers', site, {});
  const machineName = lab.blueprint.machines[callerMachineId].displayName.toUpperCase();
  const server = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'server'], 'CN', machineName, servers, {
    name: stringValue(machineName)
  });
  const ntdsSettings = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'nTDSDSA'], 'CN', 'NTDS Settings', server, {
    options: integerValue(0)
  });

  const users = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Users', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Computers', domainRoot, {});
  const domainControllersOu = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'organizationalUnit'], 'OU', 'Domain Controllers', domainRoot, {
    ou: stringValue('Domain Controllers')
  });
  const builtin = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'builtinDomain'], 'CN', 'Builtin', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'ForeignSecurityPrincipals', domainRoot, {});
  const system = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'System', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Managed Service Accounts', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Keys', domainRoot, {});

  const domainAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Admins', 512, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Users', 513, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Guests', 514, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Computers', 515, 'global');
  const domainControllers = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Controllers', 516, 'global');
  const schemaAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Schema Admins', 518, 'universal');
  const enterpriseAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Enterprise Admins', 519, 'universal');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Group Policy Creator Owners', 520, 'global');

  const builtinAdministrators = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Administrators', builtin, {
    sAMAccountName: stringValue('Administrators'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-544' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Users', builtin, {
    sAMAccountName: stringValue('Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-545' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Guests', builtin, {
    sAMAccountName: stringValue('Guests'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-546' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Remote Desktop Users', builtin, {
    sAMAccountName: stringValue('Remote Desktop Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-555' });

  const administrator = addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Administrator', 500, 512, 513);
  // The built-in domain Administrator supports both down-level and UPN logon names.
  administrator.attributes.userPrincipalName = stringValue('Administrator@' + domainDnsName);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Guest', 501, 514, 514);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'krbtgt', 502, 514, 513);

  const computer = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user', 'computer'], 'CN', machineName, domainControllersOu, {
    sAMAccountName: stringValue(machineName + '$'),
    dNSHostName: stringValue(machineName.toLowerCase() + '.' + domainDnsName),
    userAccountControl: integerValue(8192),
    primaryGroupID: integerValue(516),
    servicePrincipalName: [
      { type: 'string', value: 'HOST/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'LDAP/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'GC/' + machineName.toLowerCase() + '.' + domainDnsName }
    ]
  }, { objectSid: domainSid + '-1000' });

  server.attributes.serverReference = stringValue(computer.distinguishedName);

  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, enterpriseAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, schemaAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, domainAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, enterpriseAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllers.id, computer.id, 'member');

  const policies = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Policies', system, {});
  const defaultDomainPolicyGuid = '31b2f340-016d-11d2-945f-00c04fb984f9';
  const defaultDcPolicyGuid = '6ac1786c-016f-11d2-945f-00c04fb984f9';
  const domainPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDomainPolicyGuid.toUpperCase() + '}';
  const dcPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDcPolicyGuid.toUpperCase() + '}';
  const defaultDomainPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDomainPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Policy'),
    gPCFileSysPath: stringValue(domainPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDomainPolicyGuid });
  const defaultDcPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDcPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Controllers Policy'),
    gPCFileSysPath: stringValue(dcPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDcPolicyGuid });
  addDefaultGpoApplyAce(domainReplica, defaultDomainPolicy);
  addDefaultGpoApplyAce(domainReplica, defaultDcPolicy);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainRoot.id, defaultDomainPolicy.id, 'gpo-link', { order: 1, flags: 0 });
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllersOu.id, defaultDcPolicy.id, 'gpo-link', { order: 1, flags: 0 });

  const replicas: DirectoryReplicaState[] = [schemaReplica, configurationReplica, domainReplica];
  for (const replica of replicas) {
    replica.highestCommittedUsn = usnAllocator.value;
    replica.upToDatenessVector[invocationId] = usnAllocator.value;
  }

  const forest: ForestState = {
    id: forestId,
    rootDomainId: domainId,
    schemaPartitionId,
    configurationPartitionId,
    functionalLevel
  };
  const domain: DomainState = {
    id: domainId,
    forestId,
    namingContextPartitionId: domainPartitionId,
    rootObjectId: domainRoot.id,
    domainSid,
    domainGuid: domainRoot.objectGuid,
    dnsName: domainDnsName,
    netbiosName,
    ridAllocation: {
      nextRid: 1001,
      poolStart: 1000,
      poolEnd: 2000,
      ridMasterDcId: domainControllerId
    },
    functionalLevel: functionalLevel as DomainState['functionalLevel']
  };
  const domainController: DomainControllerState = {
    id: domainControllerId,
    machineId: callerMachineId,
    domainId,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    dsrmSecretRef,
    siteId: site.id,
    isGlobalCatalog: true,
    promotionState: 'provisioning',
    ntdsServiceState: 'stopped'
  };
  const sysvol: SysvolReplicaState = {
    domainControllerId,
    files: {
      ['Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      },
      ['Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      }
    },
    version: 0
  };

  lab.runtimeState.forests[forestId] = forest;
  lab.runtimeState.domains[domainId] = domain;
  lab.runtimeState.directoryPartitions[schemaPartitionId] = schemaPartition;
  lab.runtimeState.directoryPartitions[configurationPartitionId] = configurationPartition;
  lab.runtimeState.directoryPartitions[domainPartitionId] = domainPartition;
  lab.runtimeState.directoryReplicas[schemaReplica.id] = schemaReplica;
  lab.runtimeState.directoryReplicas[configurationReplica.id] = configurationReplica;
  lab.runtimeState.directoryReplicas[domainReplica.id] = domainReplica;
  lab.runtimeState.domainControllers[domainControllerId] = domainController;
  lab.runtimeState.sysvolReplicas[domainControllerId] = sysvol;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;

  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.forest.created', {
    forestId,
    domainId,
    domainDnsName,
    netbiosName,
    partitionCount: 3
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.domain.created', {
    domainId,
    namingContextPartitionId: domainPartitionId
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dc.provisioning', {
    domainControllerId,
    machineId: callerMachineId,
    ntdsServiceState: 'stopped'
  }, domainControllerId);

  return {
    ok: true,
    result: {
      forest,
      domain,
      domainController,
      partitions: [schemaPartition, configurationPartition, domainPartition],
      defaultObjectsCreated: Object.keys(schemaReplica.objects).length
        + Object.keys(configurationReplica.objects).length
        + Object.keys(domainReplica.objects).length
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

const DIRECTORY_FILTER_ATTRIBUTES = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

function directoryObjectAttributeValues(object: DirectoryObjectRecord, attribute: string): DirectoryAttributeValue[] {
  const key = attribute.toLowerCase();
  if (key === 'objectguid') return [{ type: 'guid', value: object.objectGuid }];
  if (key === 'objectsid') return object.objectSid ? [{ type: 'sid', value: object.objectSid }] : [];
  if (key === 'objectclass') return object.objectClasses.map(value => ({ type: 'string', value }));
  if (key === 'objectcategory') {
    const structural = getStructuralDirectoryClass(object);
    const category = structural === 'user' ? 'Person'
      : structural === 'computer' ? 'Computer'
      : structural === 'group' ? 'Group'
      : structural === 'organizationalUnit' ? 'Organizational-Unit'
      : structural === 'container' ? 'Container'
      : object.objectClasses.includes('domainDNS') ? 'Domain-DNS' : null;
    if (!category) return [];
    const marker = object.distinguishedName.search(/,DC=/i);
    const domainDn = marker >= 0 ? object.distinguishedName.slice(marker + 1)
      : /^DC=/i.test(object.distinguishedName) ? object.distinguishedName : '';
    if (!domainDn) return [];
    return [{ type: 'string', value: 'CN=' + category + ',CN=Schema,CN=Configuration,' + domainDn }];
  }
  if (key === 'distinguishedname') return [{ type: 'dn', value: object.distinguishedName }];
  if (key === 'cn' && object.rdnAttribute.toLowerCase() === 'cn') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'ou' && object.rdnAttribute.toLowerCase() === 'ou') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'dc' && object.rdnAttribute.toLowerCase() === 'dc') {
    const values = object.attributes.dc;
    return values || [{ type: 'string', value: object.rdnValue }];
  }
  const name = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
  return name ? object.attributes[name] : [];
}

function directoryAttributeValueEquals(left: DirectoryAttributeValue, right: DirectoryAttributeValue): boolean {
  if (left.type !== right.type) return false;
  if (left.type === 'string' && right.type === 'string') return left.value.toLowerCase() === right.value.toLowerCase();
  if (left.type === 'dn' && right.type === 'dn') return left.value.toLowerCase() === right.value.toLowerCase();
  return left.value === right.value;
}

function matchesDirectoryFilter(object: DirectoryObjectRecord, filter: {
  op: 'and' | 'or' | 'not' | 'eq' | 'present' | 'prefix' | 'substring';
  filters?: any[];
  filter?: any;
  attribute?: string;
  value?: any;
  initial?: string;
  any?: string[];
  final?: string;
}): boolean {
  if (filter.op === 'and') return (filter.filters || []).every(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'or') return (filter.filters || []).some(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'not') return !matchesDirectoryFilter(object, filter.filter);
  const values = directoryObjectAttributeValues(object, filter.attribute || '');
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') {
    if ((filter.attribute || '').toLowerCase() === 'objectcategory' && filter.value?.type === 'string') {
      const expected = filter.value.value.toLowerCase();
      return values.some(value => {
        if (value.type !== 'string') return false;
        const actual = value.value.toLowerCase();
        return expected.includes(',') ? actual === expected : actual.startsWith('cn=' + expected + ',');
      });
    }
    return values.some(value => directoryAttributeValueEquals(value, filter.value));
  }
  if (filter.op === 'prefix') {
    return values.some(value => value.type === 'string' && value.value.toLowerCase().startsWith(String(filter.value || '').toLowerCase()));
  }
  if (filter.op === 'substring') {
    const initial = filter.initial?.toLowerCase();
    const final = filter.final?.toLowerCase();
    const any = (filter.any || []).map(part => part.toLowerCase());
    return values.some(value => {
      if (value.type !== 'string') return false;
      const candidate = value.value.toLowerCase();
      if (initial !== undefined && !candidate.startsWith(initial)) return false;
      if (final !== undefined && !candidate.endsWith(final)) return false;
      let cursor = initial?.length || 0;
      for (const part of any) {
        const found = candidate.indexOf(part, cursor);
        if (found < 0) return false;
        cursor = found + part.length;
      }
      return cursor <= candidate.length - (final?.length || 0);
    });
  }
  return false;
}

function parentDistinguishedName(dn: string): string | null {
  let escaped = false;
  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index];
    if (escaped) { escaped = false; continue; }
    if (character === '\\') { escaped = true; continue; }
    if (character === ',') return dn.slice(index + 1);
  }
  return null;
}

function isWithinDistinguishedName(dn: string, baseDn: string): boolean {
  const candidate = dn.toLowerCase();
  const base = baseDn.toLowerCase();
  return candidate === base || candidate.endsWith(',' + base);
}

function objectMatchesSearchScope(object: DirectoryObjectRecord, baseDn: string | undefined, scope: 'base' | 'one-level' | 'subtree'): boolean {
  if (!baseDn) return true;
  if (scope === 'base') return object.distinguishedName.toLowerCase() === baseDn.toLowerCase();
  if (scope === 'one-level') return parentDistinguishedName(object.distinguishedName)?.toLowerCase() === baseDn.toLowerCase();
  return isWithinDistinguishedName(object.distinguishedName, baseDn);
}

function getDirectoryObjectClassGuidPath(objectClasses: string[]): string[] {
  return objectClasses
    .map(name => DIRECTORY_SCHEMA_CLASS_GUIDS[name.toLowerCase()])
    .filter((guid): guid is string => !!guid);
}

function getDirectoryObjectClassGuids(object: DirectoryObjectRecord): Set<string> {
  return new Set(getDirectoryObjectClassGuidPath(object.objectClasses).map(guid => guid.toLowerCase()));
}

function getDirectoryAttributeObjectTypePath(object: DirectoryObjectRecord, attributeName: string): string[] {
  const catalogEntry = Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .find(attribute => attribute.ldapDisplayName.toLowerCase() === attributeName.toLowerCase());
  if (!catalogEntry) return [];
  const structuralClass = getStructuralDirectoryClass(object);
  const classGuid = object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
    ? 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
    : structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;
  return [classGuid, catalogEntry.attributeSecurityGuid, catalogEntry.schemaIdGuid]
    .filter((guid): guid is string => !!guid);
}

// Identity metadata is a separate, minimal projection in the simulator.
// Only cataloged attributes are exposed through the authenticated attribute bag.
const DIRECTORY_IDENTITY_READ_FIELDS = new Set([
  'name', 'cn', 'ou', 'dc', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid'
]);


function directoryFilterAttributeNames(filter: Parameters<typeof matchesDirectoryFilter>[1]): string[] {
  if (filter.op === 'and' || filter.op === 'or') return (filter.filters || []).flatMap(directoryFilterAttributeNames);
  if (filter.op === 'not') return filter.filter ? directoryFilterAttributeNames(filter.filter) : [];
  return [String(filter.attribute || '').toLowerCase()];
}

function validateDirectoryClassAttributeChanges(
  objectClass: DirectoryObjectClassName,
  changes: Record<string, DirectoryAttributeValue[]>,
  existingAttributes?: Record<string, DirectoryAttributeValue[]>
): { ok: true } | { ok: false; message: string } {
  const definition = DIRECTORY_CLASS_CATALOG[objectClass];
  const allowed = new Set(definition.mayContain.map(name => name.toLowerCase()));
  for (const name of Object.keys(changes)) {
    if (!allowed.has(name.toLowerCase())) {
      return { ok: false, message: 'The attribute ' + name + ' is not permitted on the ' + objectClass + ' object class.' };
    }
  }
  for (const required of definition.mustContain) {
    const changedName = Object.keys(changes).find(name => name.toLowerCase() === required.toLowerCase());
    const existingName = Object.keys(existingAttributes || {}).find(name => name.toLowerCase() === required.toLowerCase());
    const values = changedName ? changes[changedName] : existingName ? existingAttributes?.[existingName] : undefined;
    if (!values?.length) {
      return { ok: false, message: 'The required attribute ' + required + ' must be present on the ' + objectClass + ' object class.' };
    }
  }
  return { ok: true };
}

function getStructuralDirectoryClass(object: DirectoryObjectRecord): DirectoryObjectClassName | null {
  if (object.objectClasses.includes('computer')) return 'computer';
  if (object.objectClasses.includes('group')) return 'group';
  if (object.objectClasses.includes('user')) return 'user';
  if (object.objectClasses.includes('organizationalUnit')) return 'organizationalUnit';
  if (object.objectClasses.includes('container')) return 'container';
  return null;
}

function normalizeWritableAttributes(input: Record<string, DirectoryAttributeValue[]>): {
  ok: true;
  attributes: Record<string, DirectoryAttributeValue[]>;
} | { ok: false; message: string } {
  const attributes: Record<string, DirectoryAttributeValue[]> = {};
  const canonicalNames = new Map(Object.values(DIRECTORY_ATTRIBUTE_CATALOG).map(definition => [definition.ldapDisplayName.toLowerCase(), definition.ldapDisplayName]));
  for (const [providedName, values] of Object.entries(input)) {
    const name = canonicalNames.get(providedName.toLowerCase());
    if (!name) return { ok: false, message: 'The attribute ' + providedName + ' is unknown, linked, or system-managed.' };
    const definition = DIRECTORY_ATTRIBUTE_CATALOG[name];
    if (!Array.isArray(values)) return { ok: false, message: 'The attribute ' + name + ' must be represented as a value array.' };
    if (definition.systemOnly) return { ok: false, message: 'The attribute ' + name + ' is system-managed.' };
    if (definition.singleValued && values.length > 1) return { ok: false, message: 'The attribute ' + name + ' is single-valued.' };
    if (values.some(value => value.type !== definition.attributeSyntax)) return { ok: false, message: 'The attribute ' + name + ' has an invalid value syntax.' };
    if (definition.maxLength && values.some(value => value.type === 'string' && value.value.length > definition.maxLength!)) {
      return { ok: false, message: 'The attribute ' + name + ' exceeds its maximum length.' };
    }
    if (name === 'sAMAccountName' && values.some(value => value.type === 'string'
      && (value.value.length < 1 || value.value.length > 20
        || ['"', '/', String.fromCharCode(92), '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>'].some(character => value.value.includes(character))
        || value.value.endsWith('.')))) {
      return { ok: false, message: 'The sAMAccountName contains unsupported characters or is too long.' };
    }
    if (name === 'userPrincipalName' && values.some(value => value.type === 'string'
      && (!value.value.includes('@') || value.value.startsWith('@') || value.value.endsWith('@')))) {
      return { ok: false, message: 'The userPrincipalName must contain a valid account and suffix.' };
    }
    if (name === 'dNSHostName' && values.some(value => value.type === 'string' && !normalizeDomainDnsName(value.value))) {
      return { ok: false, message: 'The dNSHostName must be a valid fully-qualified DNS name.' };
    }
    if (name === 'userAccountControl' && values.some(value => value.type === 'integer' && (value.value < 0 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The userAccountControl value is outside the supported range.' };
    }
    if (name === 'primaryGroupID' && values.some(value => value.type === 'integer' && (value.value < 1 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The primaryGroupID value is outside the supported range.' };
    }
    if (name === 'groupType' && values.some(value => value.type === 'integer' && (value.value < -0x80000000 || value.value > 0x7fffffff))) {
      return { ok: false, message: 'The groupType value is outside the signed 32-bit range.' };
    }
    attributes[name] = structuredClone(values);
  }
  return { ok: true, attributes };
}

function findDirectoryWriter(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Directory writes require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Directory writes are currently restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected writable Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica || replica.mode !== 'writable') {
    return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no writable Replica for this Naming Context.' } };
  }
  return { ok: true, domain, dc, replica };
}

function findDirectoryReader(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'GPO reads require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'GPO reads are restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica) return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no Replica for this Naming Context.' } };
  return { ok: true, domain, dc, replica };
}

function validateUniqueDirectoryAttributes(
  lab: LabRecord,
  partitionId: string,
  attributes: Record<string, DirectoryAttributeValue[]>,
  exceptObjectId?: string
): DirectoryEngineError | null {
  const sam = attributes.sAMAccountName?.find(value => value.type === 'string');
  if (sam && Object.values(lab.runtimeState.directoryReplicas).some(replica => replica.partitionId === partitionId
    && Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value.toLowerCase() === sam.value.toLowerCase())))) {
    return { code: 'DIRECTORY_SAM_EXISTS', message: 'The sAMAccountName is already in use in this Domain.' };
  }
  const upn = attributes.userPrincipalName?.find(value => value.type === 'string');
  if (upn && Object.values(lab.runtimeState.directoryReplicas).some(replica =>
    Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.userPrincipalName?.some(value => value.type === 'string' && value.value.toLowerCase() === upn.value.toLowerCase())))) {
    return { code: 'DIRECTORY_UPN_EXISTS', message: 'The userPrincipalName is already in use in this Forest.' };
  }
  return null;
}

function collectDirectorySubtree(replica: DirectoryReplicaState, rootId: string): DirectoryObjectRecord[] {
  const result: DirectoryObjectRecord[] = [];
  const queue = [rootId];
  const seen = new Set<string>();
  while (queue.length) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const object = replica.objects[id];
    if (!object) continue;
    result.push(object);
    for (const child of Object.values(replica.objects)) {
      if (child.lifecycle === 'live' && child.parentId === id) queue.push(child.id);
    }
  }
  return result;
}

function directoryDnConflict(
  replica: DirectoryReplicaState,
  distinguishedName: string,
  excludedIds: Set<string>
): boolean {
  const canonical = distinguishedName.toLowerCase();
  return Object.values(replica.objects).some(object =>
    object.lifecycle === 'live' && !excludedIds.has(object.id)
    && object.distinguishedName.toLowerCase() === canonical
  );
}

function isDirectoryContainer(object: DirectoryObjectRecord): boolean {
  return ['domainDNS', 'organizationalUnit', 'container', 'builtinDomain'].some(name => object.objectClasses.includes(name));
}

function isProtectedDirectoryObject(object: DirectoryObjectRecord): boolean {
  if (object.namingContextRoot || object.objectClasses.includes('domainDNS')) return true;
  if (object.objectSid && /-(500|502)$/.test(object.objectSid)) return true;
  return ['Domain Admins', 'Domain Controllers', 'Enterprise Admins', 'Schema Admins', 'Administrators']
    .some(name => object.rdnValue.toLowerCase() === name.toLowerCase());
}

type SecurityDescriptorSection = 'dacl' | 'sacl';
type InheritedAceView = AccessControlEntry & {
  inheritedFromObjectId: string;
  inheritedFromDistinguishedName: string;
};

function computeInheritedAces(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  section: SecurityDescriptorSection
): { ok: true; aces: InheritedAceView[] } | { ok: false; message: string } {
  const descriptorId = object.securityDescriptorId;
  const targetDescriptor = descriptorId ? replica.securityDescriptors[descriptorId] : undefined;
  if (!targetDescriptor) return { ok: false, message: 'The target Directory Object has no Security Descriptor.' };
  const protectedFlag = section === 'dacl' ? 'DACL_PROTECTED' : 'SACL_PROTECTED';
  if (targetDescriptor.controlFlags.includes(protectedFlag)) return { ok: true, aces: [] };

  const ancestors: DirectoryObjectRecord[] = [];
  const visited = new Set<string>();
  let parentId = object.parentId;
  while (parentId) {
    if (visited.has(parentId)) return { ok: false, message: 'The Directory parent chain contains a cycle.' };
    visited.add(parentId);
    const parent = replica.objects[parentId];
    if (!parent) return { ok: false, message: 'The Directory parent chain references a missing object.' };
    ancestors.push(parent);
    if (ancestors.length > 256) return { ok: false, message: 'The Directory parent chain exceeds the inheritance depth limit.' };
    parentId = parent.parentId;
  }
  ancestors.reverse();

  const targetIsContainer = isDirectoryContainer(object);
  const targetClassGuids = getDirectoryObjectClassGuids(object);
  const inherited: InheritedAceView[] = [];
  // Windows places ACEs inherited from the direct parent before ACEs inherited
  // from the grandparent and more distant ancestors.
  for (let ancestorIndex = ancestors.length - 1; ancestorIndex >= 0; ancestorIndex -= 1) {
    const ancestor = ancestors[ancestorIndex];
    const ancestorDescriptor = ancestor.securityDescriptorId
      ? replica.securityDescriptors[ancestor.securityDescriptorId]
      : undefined;
    if (!ancestorDescriptor) return { ok: false, message: 'An ancestor Directory Object has no Security Descriptor.' };

    const blockedByProtectedIntermediate = ancestors.slice(ancestorIndex + 1).some(intermediate => {
      const descriptor = intermediate.securityDescriptorId
        ? replica.securityDescriptors[intermediate.securityDescriptorId]
        : undefined;
      return descriptor?.controlFlags.includes(protectedFlag) || false;
    });
    if (blockedByProtectedIntermediate) continue;

    const distance = ancestors.length - ancestorIndex;
    for (const ace of ancestorDescriptor[section]) {
      if (ace.inherited || ace.inheritanceFlags.length === 0) continue;
      if (ace.inheritedObjectTypeGuid
        && !targetClassGuids.has(ace.inheritedObjectTypeGuid.replace(/[{}]/g, '').toLowerCase())) continue;

      const noPropagate = ace.propagationFlags.includes('no-propagate');
      if (noPropagate && distance > 1) continue;
      const containerInherit = ace.inheritanceFlags.includes('container-inherit');
      const objectInherit = ace.inheritanceFlags.includes('object-inherit');
      const appliesToTarget = targetIsContainer ? containerInherit : objectInherit;
      const propagatesThroughTarget = targetIsContainer && (containerInherit || objectInherit) && !noPropagate;
      if (!appliesToTarget && !propagatesThroughTarget) continue;

      let propagationFlags = ace.propagationFlags.filter(flag => flag !== 'no-propagate');
      if (targetIsContainer && !containerInherit && objectInherit) {
        if (!propagationFlags.includes('inherit-only')) propagationFlags.push('inherit-only');
      } else {
        propagationFlags = propagationFlags.filter(flag => flag !== 'inherit-only');
      }
      let inheritanceFlags = [...ace.inheritanceFlags];
      if (noPropagate || !targetIsContainer) {
        inheritanceFlags = [];
        propagationFlags = [];
      }

      const creatorSid = ace.trusteeSid.toUpperCase();
      const inheritedTrusteeSid = creatorSid === 'S-1-3-0'
        ? targetDescriptor.ownerSid || ace.trusteeSid
        : creatorSid === 'S-1-3-1'
          ? targetDescriptor.groupSid || ace.trusteeSid
          : ace.trusteeSid;
      inherited.push({
        ...ace,
        trusteeSid: inheritedTrusteeSid,
        inheritanceFlags,
        propagationFlags,
        inherited: true,
        inheritedFromObjectId: ancestor.id,
        inheritedFromDistinguishedName: ancestor.distinguishedName
      });
    }
  }
  return { ok: true, aces: inherited };
}

// Use the same effective DACL for directory and credential operations.
export function checkDirectoryObjectAccess(
  replica: DirectoryReplicaState, object: DirectoryObjectRecord, context: Pick<DirectoryAuthContext, 'principalSid' | 'tokenSids'>,
  requestedAccessMask: number, objectTypeGuid?: string, objectTypePath?: string[]
): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } {
  const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
  if (!descriptor) return { granted: false };
  const inherited = computeInheritedAces(replica, object, 'dacl');
  if (!inherited.ok) return { granted: false };
  const result = evaluateDirectoryAccess({
    descriptor, object, principalSid: context.principalSid, tokenSids: context.tokenSids,
    requestedAccessMask, objectTypeGuid, objectTypePath, inheritedAces: inherited.aces
  });
  return { granted: result.granted, result };
}

function hasInvalidRdnControlCharacters(value: string): boolean {
  return Array.from(value).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127);
}

function updateDirectorySubtreeDns(
  replica: DirectoryReplicaState,
  subtree: DirectoryObjectRecord[],
  root: DirectoryObjectRecord,
  parent: DirectoryObjectRecord | null,
  newRdnValue: string | null,
  allocator: { value: number },
  now: number
): void {
  if (newRdnValue != null) {
    root.rdnValue = newRdnValue;
    root.attributes.name = stringValue(newRdnValue);
    root.attributes[root.rdnAttribute.toLowerCase()] = stringValue(newRdnValue);
  }
  root.parentId = parent?.id;
  const subtreeIds = new Set(subtree.map(object => object.id));
  for (const object of subtree) {
    if (object.id === root.id) {
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + (parent ? ',' + parent.distinguishedName : '');
    } else {
      const currentParent = object.parentId ? replica.objects[object.parentId] : undefined;
      if (!currentParent || !subtreeIds.has(currentParent.id)) continue;
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + ',' + currentParent.distinguishedName;
    }
    object.modifiedAt = now;
    object.usnChanged = ++allocator.value;
  }
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function synchronizeDirectoryUsn(lab: LabRecord, dcId: string, allocator: { value: number }): void {
  for (const replica of Object.values(lab.runtimeState.directoryReplicas)) {
    if (replica.domainControllerId !== dcId) continue;
    replica.highestCommittedUsn = Math.max(replica.highestCommittedUsn, allocator.value);
    replica.upToDatenessVector[replica.invocationId] = Math.max(replica.upToDatenessVector[replica.invocationId] || 0, allocator.value);
  }
}

type DirectoryGroupScope = 'global' | 'universal' | 'domain-local';
type MembershipSource = 'linked' | 'primary-group';

interface DirectoryGroupTypeInfo {
  scope: DirectoryGroupScope;
  securityEnabled: boolean;
}

interface GroupMemberProjection {
  object: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaGroupIds: string[];
}

interface MemberOfProjection {
  group: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaObjectIds: string[];
}

function groupTypeInfoFromValue(value: number): DirectoryGroupTypeInfo | null {
  const flags = value >>> 0;
  const scopeBits = flags & 0x0000000e;
  const scope: DirectoryGroupScope | null = scopeBits === 0x2
    ? 'global'
    : scopeBits === 0x4
      ? 'domain-local'
      : scopeBits === 0x8
        ? 'universal'
        : null;
  return scope ? { scope, securityEnabled: (flags & 0x80000000) !== 0 } : null;
}

function groupTypeInfo(group: DirectoryObjectRecord): DirectoryGroupTypeInfo | null {
  if (!group.objectClasses.includes('group')) return null;
  const value = group.attributes.groupType?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? groupTypeInfoFromValue(value.value) : null;
}

function isUserOrComputer(object: DirectoryObjectRecord): boolean {
  return object.objectClasses.includes('user') || object.objectClasses.includes('computer');
}

function primaryGroupIdOf(object: DirectoryObjectRecord): number | null {
  const value = object.attributes.primaryGroupID?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}

function groupRidForDomain(group: DirectoryObjectRecord, domainSid: string): number | null {
  const prefix = domainSid + '-';
  if (!group.objectSid?.startsWith(prefix)) return null;
  const ridText = group.objectSid.slice(prefix.length);
  if (!/^\d+$/.test(ridText)) return null;
  const rid = Number(ridText);
  return Number.isSafeInteger(rid) && rid > 0 ? rid : null;
}

function findPrimaryGroupByRid(replica: DirectoryReplicaState, domainSid: string, rid: number): DirectoryObjectRecord | null {
  const sid = domainSid + '-' + rid;
  return Object.values(replica.objects).find(object =>
    object.lifecycle === 'live' && object.objectClasses.includes('group') && object.objectSid === sid
  ) || null;
}

function isPrimaryGroupMember(group: DirectoryObjectRecord, member: DirectoryObjectRecord, domainSid: string): boolean {
  const groupRid = groupRidForDomain(group, domainSid);
  return groupRid != null && primaryGroupIdOf(member) === groupRid;
}

function groupScopeAllowsMember(parentScope: DirectoryGroupScope, memberScope: DirectoryGroupScope): boolean {
  if (parentScope === 'global') return memberScope === 'global';
  if (parentScope === 'universal') return memberScope === 'global' || memberScope === 'universal';
  return true;
}

function wouldCreateGroupCycle(replica: DirectoryReplicaState, parentGroupId: string, memberGroupId: string): boolean {
  const pending: Array<{ groupId: string; depth: number }> = [{ groupId: memberGroupId, depth: 0 }];
  const visited = new Set<string>();
  while (pending.length) {
    const current = pending.pop()!;
    if (current.groupId === parentGroupId) return true;
    if (visited.has(current.groupId)) continue;
    visited.add(current.groupId);
    if (current.depth >= 32) return true;
    for (const link of Object.values(replica.linkedValues)) {
      if (link.kind !== 'member' || link.sourceObjectId !== current.groupId) continue;
      const target = replica.objects[link.targetObjectId];
      if (target?.lifecycle === 'live' && target.objectClasses.includes('group')) {
        pending.push({ groupId: target.id, depth: current.depth + 1 });
      }
    }
  }
  return visited.size > 10000;
}

function directGroupMembers(replica: DirectoryReplicaState, group: DirectoryObjectRecord, domainSid: string): GroupMemberProjection[] {
  const members = new Map<string, GroupMemberProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.sourceObjectId !== group.id) continue;
    const object = replica.objects[link.targetObjectId];
    if (!object || object.lifecycle !== 'live') continue;
    members.set(object.id, { object, membershipTypes: ['linked'], viaGroupIds: [group.id] });
  }
  const groupRid = groupRidForDomain(group, domainSid);
  if (groupRid != null) {
    for (const object of Object.values(replica.objects)) {
      if (object.lifecycle !== 'live' || !isUserOrComputer(object) || primaryGroupIdOf(object) !== groupRid) continue;
      const existing = members.get(object.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        members.set(object.id, { object, membershipTypes: ['primary-group'], viaGroupIds: [group.id] });
      }
    }
  }
  return [...members.values()];
}

function listGroupMembers(replica: DirectoryReplicaState, rootGroup: DirectoryObjectRecord, domainSid: string, recursive: boolean): GroupMemberProjection[] {
  const results = new Map<string, GroupMemberProjection>();
  const pending: Array<{ groupId: string; depth: number; path: string[] }> = [
    { groupId: rootGroup.id, depth: 0, path: [] }
  ];
  const visitedGroups = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedGroups.has(current.groupId)) continue;
    visitedGroups.add(current.groupId);
    const group = replica.objects[current.groupId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    const path = [...current.path, group.id];
    for (const member of directGroupMembers(replica, group, domainSid)) {
      const existing = results.get(member.object.id);
      if (existing) {
        for (const source of member.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const groupId of path) if (!existing.viaGroupIds.includes(groupId)) existing.viaGroupIds.push(groupId);
      } else {
        results.set(member.object.id, { object: member.object, membershipTypes: [...member.membershipTypes], viaGroupIds: path });
      }
      if (recursive && member.object.objectClasses.includes('group') && current.depth < 32) {
        pending.push({ groupId: member.object.id, depth: current.depth + 1, path });
      }
    }
  }
  return [...results.values()].sort((left, right) => left.object.distinguishedName.localeCompare(right.object.distinguishedName));
}

function directMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string): MemberOfProjection[] {
  const groups = new Map<string, MemberOfProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.targetObjectId !== object.id) continue;
    const group = replica.objects[link.sourceObjectId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    groups.set(group.id, { group, membershipTypes: ['linked'], viaObjectIds: [object.id] });
  }
  const primaryGroupId = primaryGroupIdOf(object);
  if (primaryGroupId != null) {
    const group = findPrimaryGroupByRid(replica, domainSid, primaryGroupId);
    if (group) {
      const existing = groups.get(group.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        groups.set(group.id, { group, membershipTypes: ['primary-group'], viaObjectIds: [object.id] });
      }
    }
  }
  return [...groups.values()];
}

function listObjectMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string, recursive: boolean): MemberOfProjection[] {
  const results = new Map<string, MemberOfProjection>();
  const pending: Array<{ objectId: string; depth: number; path: string[] }> = [
    { objectId: object.id, depth: 0, path: [] }
  ];
  const visitedObjects = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedObjects.has(current.objectId)) continue;
    visitedObjects.add(current.objectId);
    const currentObject = replica.objects[current.objectId];
    if (!currentObject || currentObject.lifecycle !== 'live') continue;
    const path = [...current.path, current.objectId];
    for (const membership of directMemberOfGroups(replica, currentObject, domainSid)) {
      const existing = results.get(membership.group.id);
      if (existing) {
        for (const source of membership.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const objectId of path) if (!existing.viaObjectIds.includes(objectId)) existing.viaObjectIds.push(objectId);
      } else {
        results.set(membership.group.id, { group: membership.group, membershipTypes: [...membership.membershipTypes], viaObjectIds: path });
      }
      if (recursive && current.depth < 32) pending.push({ objectId: membership.group.id, depth: current.depth + 1, path });
    }
  }
  return [...results.values()].sort((left, right) => left.group.distinguishedName.localeCompare(right.group.distinguishedName));
}

// Internal transaction helper. Caller is responsible for revalidating the
// selected DC, credentials, revisions and CreateChild permission.
export function stageDomainJoinAccount(
  lab: LabRecord, machineId: string, computerName: string, dc: DomainControllerState, domain: DomainState,
  replica: DirectoryReplicaState, parent: DirectoryObjectRecord, credential: MachineTrustPair,
  actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string }> {
  const machine = lab.runtimeState.machines[machineId];
  const machineName = String(computerName || '').trim().toUpperCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(machineName) || /^\d+$/.test(machineName)) {
    return failure('DIRECTORY_INVALID_REQUEST', 'The Runtime computer name must be a valid 1 to 15 character Windows name.');
  }
  if (!machine) return failure('DIRECTORY_NOT_FOUND', 'The member Machine does not exist.');
  const fqdn = machineName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  if (machine.domainMembership) return failure('DIRECTORY_OBJECT_EXISTS', 'A membership preparation already exists.');
  const attributes = {
    name: stringValue(machineName), cn: stringValue(machineName),
    sAMAccountName: stringValue(machineName + '$'), dNSHostName: stringValue(fqdn),
    servicePrincipalName: ['HOST/' + machineName, 'HOST/' + fqdn, 'RestrictedKrbHost/' + machineName, 'RestrictedKrbHost/' + fqdn].map(value => ({ type: 'string' as const, value })),
    userAccountControl: integerValue(4098), primaryGroupID: integerValue(515)
  };
  const spns = new Set(attributes.servicePrincipalName.map(v => v.value.toLowerCase()));
  const candidates = Object.values(replica.objects).filter(object => object.lifecycle === 'live' &&
    ((object.parentId === parent.id && object.rdnValue.toLowerCase() === machineName.toLowerCase()) ||
      object.attributes.sAMAccountName?.some(v => v.type === 'string' && v.value.toLowerCase() === (machineName + '$').toLowerCase()) ||
      object.attributes.dNSHostName?.some(v => v.type === 'string' && v.value.toLowerCase() === fqdn) ||
      object.attributes.servicePrincipalName?.some(v => v.type === 'string' && spns.has(v.value.toLowerCase()))));
  if (candidates.length > 1) return failure('DIRECTORY_OBJECT_EXISTS', 'Multiple Computer objects match this machine identity.');
  const existing = candidates[0];
  const primary = findPrimaryGroupByRid(replica, domain.domainSid, 515);
  const groupType = primary && groupTypeInfo(primary);
  if (!primary || !groupType || groupType.scope !== 'global' || !groupType.securityEnabled) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'Domain Computers must be a live security-enabled Global Group.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(r => r.domainControllerId === dc.id).map(r => r.highestCommittedUsn)) };
  let object: DirectoryObjectRecord;
  let reusedExistingAccount = false;
  if (existing) {
    const existingSam = existing.attributes.sAMAccountName?.find(v => v.type === 'string');
    const existingDns = existing.attributes.dNSHostName?.find(v => v.type === 'string');
    const existingUac = existing.attributes.userAccountControl?.find(v => v.type === 'integer');
    const metadata = replica.attributeReplicationMetadata[existing.id + ':unicodepwd'];
    if (!existing.objectClasses.includes('computer') || existing.parentId !== parent.id ||
      existing.rdnValue.toLowerCase() !== machineName.toLowerCase() ||
      existingSam?.value.toLowerCase() !== (machineName + '$').toLowerCase() ||
      existingDns?.value.toLowerCase() !== fqdn ||
      existingUac?.type !== 'integer' || (existingUac.value & 0x1000) === 0 || (existingUac.value & 2) === 0 ||
      existing.machineTrustRef || existing.credentialRef || !metadata) {
      return failure('DIRECTORY_OBJECT_EXISTS', 'A matching Computer object exists but is not a reusable disabled domain member account.');
    }
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes, existing.id);
    if (unique) return { ok: false, error: unique };
    const usn = ++allocator.value;
    existing.attributes = { ...existing.attributes, ...attributes };
    existing.machineTrustRef = credential.dc;
    existing.modifiedAt = now;
    existing.usnChanged = usn;
    metadata.version += 1;
    metadata.originatingChangeTime = now;
    metadata.originatingInvocationId = replica.invocationId;
    metadata.originatingUsn = usn;
    metadata.localUsn = usn;
    object = existing;
    reusedExistingAccount = true;
  } else {
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes);
    if (unique) return { ok: false, error: unique };
    const rid = domain.ridAllocation.nextRid;
    if (rid > (domain.ridAllocation.poolEnd || 0xffffffff)) return failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID pool is exhausted.');
    domain.ridAllocation.nextRid = rid + 1;
    object = addObject(replica, replica.partitionId, domain.domainSid, now, allocator,
      DIRECTORY_CLASS_CATALOG.computer.objectClasses, 'CN', machineName, parent, attributes,
      { objectSid: domain.domainSid + '-' + rid });
    object.machineTrustRef = credential.dc;
    replica.attributeReplicationMetadata[object.id + ':unicodepwd'] = {
      objectId: object.id, attributeName: 'unicodePwd', version: 1,
      originatingChangeTime: now, originatingInvocationId: replica.invocationId,
      originatingUsn: object.usnChanged, localUsn: object.usnChanged
    };
  }
  machine.domainMembership = { kind: 'account-provisioned', phase:'account-provisioned',
    secureChannelState:'not-established',domainId: domain.id,
    domainControllerId: dc.id, computerObjectId: object.id, computerName: machineName,
    preparedAt: now, machineTrustRef: credential.member };
  machine.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-join.account-provisioned',
    { machineId, domainId: domain.id, computerObjectId: object.id, trustEstablished: false, reusedExistingAccount }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: object.id }, directoryRevision: lab.runtimeState.directoryRevision };
}
function sameMachineTrustReference(a:MachineTrustReference|undefined,b:MachineTrustReference|undefined):boolean{
  return !!a&&!!b&&a.id===b.id&&a.pairId===b.pairId&&a.generation===b.generation&&
    a.endpoint===b.endpoint&&a.format===b.format;
}

// Internal transaction helper. The caller must have authenticated the existing
// secure channel and atomically rotated the encrypted member/DC vault pair.
export function disableDomainJoinMachineAccount(
  lab: LabRecord, machineId: string, expectedMemberReference: MachineTrustReference,
  expectedDcReference: MachineTrustReference, actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string; userAccountControl: number; accountRetained: true }> {
  const machine = lab.runtimeState.machines[machineId], membership = machine?.domainMembership;
  if (!machine || !membership?.machineTrustRef) return failure('DIRECTORY_NOT_FOUND', 'The machine has no domain membership.');
  if (membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
    return failure('DIRECTORY_REVISION_CONFLICT', 'Only a joined machine with an established secure channel can leave the Domain.');
  }
  if (!sameMachineTrustReference(membership.machineTrustRef, expectedMemberReference) ||
    expectedMemberReference.endpoint !== 'member' || expectedDcReference.endpoint !== 'dc' ||
    expectedMemberReference.pairId !== expectedDcReference.pairId ||
    expectedMemberReference.generation !== expectedDcReference.generation ||
    expectedMemberReference.id === expectedDcReference.id) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The member/DC machine-trust pair changed before Domain Leave.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica = domain && dc && dc.domainId === domain.id
    ? Object.values(lab.runtimeState.directoryReplicas).find(value =>
      value.domainControllerId === dc.id && value.partitionId === domain.namingContextPartitionId && value.mode === 'writable')
    : undefined;
  const account = replica?.objects[membership.computerObjectId];
  if (!domain || !dc || !replica || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')) {
    return failure('DIRECTORY_NOT_FOUND', 'The joined Computer account or writable Domain NC is unavailable.');
  }
  if (!account.machineTrustRef || !sameMachineTrustReference(account.machineTrustRef, expectedDcReference) || account.credentialRef) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The Domain Computer account no longer matches the established machine-trust pair.');
  }
  const uac = account.attributes.userAccountControl?.find(value => value.type === 'integer');
  const metadata = replica.attributeReplicationMetadata[account.id + ':useraccountcontrol'];
  if (!uac || uac.type !== 'integer' || (uac.value & 0x1000) === 0 || (uac.value & 2) !== 0 || !metadata) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'The Computer account is not an enabled workstation-trust account with replication metadata.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value => value.domainControllerId === dc.id).map(value => value.highestCommittedUsn)) };
  const usn = ++allocator.value;
  const disabledValue = uac.value | 2;
  account.attributes.userAccountControl = [{ type: 'integer', value: disabledValue }];
  account.modifiedAt = now;
  account.usnChanged = usn;
  metadata.version += 1;
  metadata.originatingChangeTime = now;
  metadata.originatingInvocationId = replica.invocationId;
  metadata.originatingUsn = usn;
  metadata.localUsn = usn;
  delete account.machineTrustRef;
  delete machine.domainMembership;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  machine.revision += 1;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-leave.completed', {
    machineId, domainId: domain.id, computerObjectId: account.id,
    previousUserAccountControl: uac.value, userAccountControl: disabledValue,
    computerAccountDeleted: false, machineTrustInvalidated: true
  }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: account.id, userAccountControl: disabledValue, accountRetained: true },
    directoryRevision: lab.runtimeState.directoryRevision };
}

export function rotateDomainJoinMachineTrust(
  lab:LabRecord,machineId:string,currentPair:MachineTrustPair,nextPair:MachineTrustPair,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no paired domain-join credential.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  if(currentPair.member.endpoint!=='member'||currentPair.dc.endpoint!=='dc'||
    currentPair.member.pairId!==currentPair.dc.pairId||
    currentPair.member.generation!==currentPair.dc.generation||
    !sameMachineTrustReference(membership.machineTrustRef,currentPair.member))
    return failure('DIRECTORY_REVISION_CONFLICT','The member machine-trust reference changed before password rotation.');
  if(nextPair.member.endpoint!=='member'||nextPair.dc.endpoint!=='dc'||
    nextPair.member.pairId!==nextPair.dc.pairId||nextPair.member.generation!==nextPair.dc.generation||
    nextPair.member.pairId===currentPair.member.pairId||
    nextPair.member.generation!==currentPair.member.generation+1||
    nextPair.dc.generation!==currentPair.dc.generation+1||
    nextPair.member.format!=='utf16le-machine-password'||nextPair.dc.format!=='utf16le-machine-password')
    return failure('DIRECTORY_SCHEMA_VIOLATION','The replacement machine-trust generation is invalid.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  if(!sameMachineTrustReference(account.machineTrustRef,currentPair.dc))
    return failure('DIRECTORY_REVISION_CONFLICT','The DC machine-trust reference changed before password rotation.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  const metadataKey=account.id+':unicodepwd';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The unicodePwd replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  account.machineTrustRef=nextPair.dc;
  membership.machineTrustRef=nextPair.member;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.machine-password-rotated',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:nextPair.dc.generation
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

// The member must first receive a disabled Computer object. Enabling it is a
// separate authorized directory mutation, not an incidental side effect of
// object creation or a test fixture edit.
export function enableDomainJoinMachineAccount(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string;userAccountControl:number}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')!=='account-provisioned')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine account is not awaiting enablement.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The member trust reference changed before account enablement.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  const dcReference=account.machineTrustRef;
  if(!dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||dcReference.id===expectedMemberReference.id||
    account.credentialRef)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The member and DC machine-trust references are not a valid pair.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&0x1000)===0||(uac.value&2)===0)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The Computer account is not in the expected disabled workstation-trust state.');
  const metadataKey=account.id+':useraccountcontrol';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The userAccountControl replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  const enabledValue=uac.value&~2;
  account.attributes.userAccountControl=[{type:'integer',value:enabledValue}];
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.account-enabled',{
    machineId,domainId:domain.id,computerObjectId:account.id,
    previousUserAccountControl:uac.value,userAccountControl:enabledValue
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id,userAccountControl:enabledValue},
    directoryRevision:lab.runtimeState.directoryRevision};
}

// Called only after the Host has verified mutual Netlogon authentication and
// both GetCapabilities authenticators. A new machine password invalidates
// this state and requires the channel to be established again.
export function markDomainJoinSecureChannelEstablished(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','A disabled Computer account cannot establish a machine secure channel.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine-trust generation changed during secure-channel establishment.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  const dcReference=account?.machineTrustRef;
  const uac=account?.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer')||
    !dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_REVISION_CONFLICT','The enabled Computer account no longer matches the authenticated machine trust.');
  if(membership.phase==='joined'&&membership.secureChannelState==='established')
    return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
  if(membership.phase!=='account-enabled')
    return failure('DIRECTORY_REVISION_CONFLICT','The membership lifecycle is not ready to establish its secure channel.');
  membership.phase='joined';
  membership.secureChannelState='established';
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.secure-channel-established',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:expectedMemberReference.generation
  },dc.id);
  event.actorSid=account.objectSid??'S-1-5-18';
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

function isPendingJoinAccount(lab: LabRecord, objectId: string): boolean {
  return Object.values(lab.runtimeState.machines).some(m => m.domainMembership?.computerObjectId === objectId);
}

export class DirectoryEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault = new SecretVault(),
    private readonly now: () => number = () => Date.now()
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    operation: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID(),
    authContext?: DirectoryAuthContext
  ): Promise<DirectoryEngineResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = DirectoryEngineRequestSchema.safeParse({ operation, arguments: args });
    if (!parsed.success) {
      return failure('DIRECTORY_INVALID_REQUEST', 'The Directory Engine request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      });
    }

    if (parsed.data.operation === 'forest.preflight') {
      const request = parsed.data.arguments;
      try {
        const lab = await this.repository.getLab(labId);
        const preflight = preflightFailure(lab, callerMachineId, runtimeId, this.now());
        if (preflight) return { ok: false, error: preflight };
        const dnsName = normalizeDomainDnsName(request.domainDnsName);
        const netbiosName = normalizeNetbiosName(request.netbiosName);
        if (!dnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
        if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');
        const functionalLevel = request.functionalLevel || 'WindowsServer2025';
        const forests = Object.values(lab.runtimeState.forests);
        const domains = Object.values(lab.runtimeState.domains);
        const controllers = Object.values(lab.runtimeState.domainControllers);
        if (!forests.length && !domains.length && !controllers.length) {
          return { ok: true, result: { mode: 'create' }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        // This is a read-only recovery hint, not a second bootstrap. Only the
        // same single forest, domain and DC can be resumed by its own Runtime.
        const dc = controllers.find(item => item.machineId === callerMachineId);
        const domain = dc && lab.runtimeState.domains[dc.domainId];
        const forest = domain && lab.runtimeState.forests[domain.forestId];
        if (forests.length !== 1 || domains.length !== 1 || controllers.length !== 1
          || !dc || !domain || !forest || dc.promotionState === 'failed'
          || domain.dnsName !== dnsName || domain.netbiosName !== netbiosName
          || forest.functionalLevel !== functionalLevel || domain.functionalLevel !== functionalLevel) {
          return failure('DIRECTORY_FOREST_EXISTS', 'A different Forest or Domain Controller already exists in this Lab.');
        }
        return {
          ok: true, result: { mode: 'resume', domain, domainController: dc },
          directoryRevision: lab.runtimeState.directoryRevision
        };
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The Forest prerequisites could not be read.');
      }
    }

    if (parsed.data.operation === 'forest.bootstrap') {
      const bootstrapArguments = parsed.data.arguments;
      let secretRef: SecretRef;
      try {
        secretRef = await this.secretVault.create(labId, 'dsrm-password', bootstrapArguments.dsrmPassword, callerMachineId);
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED', cause instanceof Error ? cause.message : 'The DSRM SecretRef could not be created.');
      }
      try {
        const result = await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const value = createForest(current, callerMachineId, runtimeId, bootstrapArguments, secretRef, this.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await this.secretVault.delete(labId, secretRef, callerMachineId);
        return result;
      } catch (cause) {
        await this.secretVault.delete(labId, secretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Forest could not be persisted.');
      }
    }

    const checkAccess = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requestedAccessMask: number,
      objectTypeGuid?: string,
      objectTypePath?: string[]
    ): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } => {
      // Calls without an Auth Context are reserved for trusted Host bootstrap/
      // provisioning code. WinLabRuntimeAdapter requires a live context for
      // every user-originated Directory mutation.
      if (!authContext) return { granted: true };
      if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) return { granted: false };
      return checkDirectoryObjectAccess(replica, object, authContext, requestedAccessMask, objectTypeGuid, objectTypePath);
    };

    // Hosted Runtime requires a live Host Auth Context for directory data
    // reads. Calls without a context here remain trusted Host-internal calls.
    // This deliberately conservative v1 visibility model requires ListChildren
    // on the ancestor chain, rather than simulating optional AD List Object mode.
    const isReadableIdentity = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean => {
      if (!authContext) return true;
      if (object.lifecycle !== 'live' || replica.domainControllerId !== authContext.domainControllerId) return false;
      const visited = new Set<string>([object.id]);
      let parentId = object.parentId;
      while (parentId) {
        if (visited.has(parentId) || visited.size > 256) return false;
        visited.add(parentId);
        const parent = replica.objects[parentId];
        if (!parent || parent.lifecycle !== 'live'
          || !checkAccess(lab, replica, parent, DirectoryAccessMask.ListChildren).granted) return false;
        parentId = parent.parentId;
      }
      return true;
    };

    const canReadAttribute = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: string): boolean => {
      if (!authContext) return true;
      const name = attribute.toLowerCase();
      if (DIRECTORY_IDENTITY_READ_FIELDS.has(name)) return true;
      const path = getDirectoryAttributeObjectTypePath(object, attribute);
      if (!path.length) return false;
      return checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    const projectReadableObject = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): DirectoryObjectRecord | null => {
      if (!authContext) return object;
      if (!isReadableIdentity(lab, replica, object)
        || !checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty).granted) return null;
      const { credentialRef: _credentialRef, machineTrustRef: _machineTrustRef, ...record } = object;
      const attributes: DirectoryObjectRecord['attributes'] = {};
      for (const [name, values] of Object.entries(object.attributes)) {
        // Identity fields are derived below, never copied from arbitrary
        // stored attributes. Unknown attribute GUIDs are withheld in v1.
        if (DIRECTORY_IDENTITY_READ_FIELDS.has(name.toLowerCase())) continue;
        if (canReadAttribute(lab, replica, object, name)) attributes[name] = values;
      }
      attributes.name = stringValue(object.rdnValue);
      attributes[object.rdnAttribute.toLowerCase()] = stringValue(object.rdnValue);
      return { ...record, attributes };
    };

    const mutationObjectResult = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord) =>
      projectReadableObject(lab, replica, object) || { id: object.id, redacted: true };

    const canReadDescriptor = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean =>
      !authContext || (isReadableIdentity(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadControl).granted);

    const canReadSacl = (): boolean => !authContext
      || authContext.principalSid === 'S-1-5-18'
      || authContext.tokenSids.includes('S-1-5-32-544');

    const visibleDescriptor = (descriptor: SecurityDescriptor) => !authContext ? descriptor : {
      ...descriptor,
      sacl: canReadSacl() ? descriptor.sacl : [],
      saclReadable: canReadSacl()
    };

    const canReadMembership = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: 'member' | 'memberof'): boolean => {
      if (!authContext) return true;
      const path = [...getDirectoryObjectClassGuidPath(object.objectClasses).slice(-1), ...DIRECTORY_MEMBERSHIP_READ_GUIDS[attribute]];
      return !!projectReadableObject(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    // member / memberOf are linked attributes in AD DS, not ordinary values in
    // the writable attribute bag. Project only direct links and apply the same
    // visibility checks used by the dedicated membership read operations.
    const projectSearchObject = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requiredLinkedAttributes: string[] = []
    ): DirectoryObjectRecord | null => {
      const projected = projectReadableObject(lab, replica, object);
      if (!projected) return null;
      const attributes = { ...projected.attributes };
      delete attributes.member;
      delete attributes.memberOf;

      const linkedDns = (attribute: 'member' | 'memberof'): DirectoryAttributeValue[] | null => {
        if (!canReadMembership(lab, replica, object, attribute)) return null;
        const relatedIds = Object.values(replica.linkedValues)
          .filter(link => link.kind === 'member' && (attribute === 'member'
            ? link.sourceObjectId === object.id : link.targetObjectId === object.id))
          .map(link => attribute === 'member' ? link.targetObjectId : link.sourceObjectId);
        const values: DirectoryAttributeValue[] = [];
        for (const relatedId of relatedIds) {
          const related = replica.objects[relatedId];
          if (!related || related.lifecycle !== 'live' || !projectReadableObject(lab, replica, related)) return null;
          if (attribute === 'memberof' && !canReadMembership(lab, replica, related, 'member')) return null;
          values.push({ type: 'dn', value: related.distinguishedName });
        }
        return values;
      };

      if (object.objectClasses.includes('group')) {
        const memberValues = linkedDns('member');
        if (memberValues === null && requiredLinkedAttributes.includes('member')) return null;
        if (memberValues !== null) attributes.member = memberValues;
      } else if (requiredLinkedAttributes.includes('member')) {
        // A non-Group has no member attribute; this is a real absence, not
        // an unreadable linked-value projection.
        delete attributes.member;
      }
      const memberOfValues = linkedDns('memberof');
      if (memberOfValues === null && requiredLinkedAttributes.includes('memberof')) return null;
      if (memberOfValues !== null) attributes.memberOf = memberOfValues;
      return { ...projected, attributes };
    };

    if (parsed.data.operation === 'security-descriptor.audit-check') {
      const auditArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for SACL auditing.');
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, this.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.'), changed: false };
          }
          const domain = current.runtimeState.domains[authContext.domainId];
          const locatedReplica = domain ? Object.values(current.runtimeState.directoryReplicas).find(candidate =>
            candidate.domainControllerId === authContext.domainControllerId
            && candidate.partitionId === domain.namingContextPartitionId
            && !!candidate.objects[auditArguments.objectId]
          ) : undefined;
          const object = locatedReplica?.objects[auditArguments.objectId];
          if (!locatedReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The audited Directory Object does not exist on the authenticated Domain Controller.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? locatedReplica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The audited object has no Security Descriptor.'), changed: false };
          if (!descriptor.controlFlags.includes('SACL_PRESENT')) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const inherited = computeInheritedAces(locatedReplica, object, 'sacl');
          if (!inherited.ok) return { value: failure('DIRECTORY_NOT_SUPPORTED', inherited.message), changed: false };
          const token = new Set([authContext.principalSid, ...authContext.tokenSids].map(value => value.toUpperCase()));
          const objectTypeGuids = new Set(getDirectoryObjectClassGuids(object));
          for (const attributeName of auditArguments.attributeNames) {
            for (const guid of getDirectoryAttributeObjectTypePath(object, attributeName)) objectTypeGuids.add(guid.toLowerCase());
          }
          const aces = [...descriptor.sacl, ...inherited.aces];
          const matched = aces.map((ace, index) => ({ ace, index })).filter(({ ace }) => {
            const auditFlags = ace.auditFlags || ['success', 'failure'];
            const objectTypeMatches = !ace.objectTypeGuid
              || objectTypeGuids.has(ace.objectTypeGuid.replace(/[{}]/g, '').toLowerCase());
            return ace.aceType === 'audit'
              && token.has(ace.trusteeSid.toUpperCase())
              && auditFlags.includes(auditArguments.outcome)
              && objectTypeMatches
              && (mapGenericRights(ace.accessMask) & auditArguments.requestedAccessMask) !== 0
              && !ace.propagationFlags.includes('inherit-only');
          });
          if (!matched.length) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const sequence = current.runtimeState.directoryEventSequence + 1;
          current.runtimeState.directoryEventSequence = sequence;
          const event = {
            id: makeId('directory-event'),
            labId: current.metadata.id,
            domainControllerId: authContext.domainControllerId,
            actorSid: authContext.principalSid,
            correlationId,
            sequence,
            simulatedAt: this.now(),
            recordedAt: this.now(),
            type: 'directory.object.access.audited',
            payload: {
              objectId: object.id,
              distinguishedName: object.distinguishedName,
              principalSid: authContext.principalSid,
              requestedAccessMask: auditArguments.requestedAccessMask,
              outcome: auditArguments.outcome,
              matchedAceIndexes: matched.map(item => item.index),
              matchedTrustees: [...new Set(matched.map(item => item.ace.trusteeSid))]
            }
          };
          current.runtimeState.directoryEvents.push(event);
          if (current.runtimeState.directoryEvents.length > 2000) current.runtimeState.directoryEvents.shift();
          return { value: { ok: true, result: { objectId: object.id, matched: true,
            matchedAceIndexes: matched.map(item => item.index), eventId: event.id },
            directoryRevision: current.runtimeState.directoryRevision }, changed: true };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'SACL audit evaluation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.access-check') {
      const accessArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for AccessCheck.');
      try {
        const lab = await this.repository.getLab(labId);
        if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
        }
        const located = Object.values(lab.runtimeState.directoryReplicas)
          .map(replica => ({ replica, object: replica.objects[accessArguments.objectId] }))
          .find(item => !!item.object);
        if (!located || !located.object || located.object.lifecycle !== 'live') {
          return failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.');
        }
        if (!canReadDescriptor(lab, located.replica, located.object)) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading AccessCheck diagnostics requires READ_CONTROL on the object.');
        }
        const descriptor = located.object.securityDescriptorId
          ? located.replica.securityDescriptors[located.object.securityDescriptorId]
          : undefined;
        if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.');
        const inherited = computeInheritedAces(located.replica, located.object, 'dacl');
        if (!inherited.ok) return failure('DIRECTORY_NOT_SUPPORTED', inherited.message);
        const attributeDefinition = accessArguments.objectTypeGuid
          ? Object.values(DIRECTORY_ATTRIBUTE_CATALOG).find(attribute =>
              attribute.schemaIdGuid.toLowerCase() === accessArguments.objectTypeGuid?.toLowerCase())
          : undefined;
        const propertyOnly = (accessArguments.requestedAccessMask
          & ~(DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty)) === 0;
        const result = evaluateDirectoryAccess({
          descriptor, object: located.object,
          principalSid: authContext.principalSid,
          tokenSids: authContext.tokenSids,
          requestedAccessMask: accessArguments.requestedAccessMask,
          objectTypeGuid: accessArguments.objectTypeGuid,
          ...(propertyOnly && attributeDefinition
            ? { objectTypePath: getDirectoryAttributeObjectTypePath(located.object, attributeDefinition.ldapDisplayName) }
            : {}),
          inheritedAces: inherited.aces
        });
        return { ok: true, result: { ...result, objectId: located.object.id, principalSid: authContext.principalSid }, directoryRevision: lab.runtimeState.directoryRevision };
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'AccessCheck could not be completed.');
      }
    }

    if (parsed.data.operation === 'gpo.gpt.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy updates require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[updateArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; policy updates are not supported for this GPO.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const path = updateArguments.relativePath.replace(/\\/g, '/');
          const segments = path.split('/');
          if (path !== updateArguments.relativePath || segments.length < 2
            || segments.some(segment => !segment || segment === '.' || segment === '..'
              || !/^[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?$/.test(segment))
            || segments[0].toLowerCase() !== (updateArguments.category === 'user' ? 'user' : 'machine')
            || segments.some(segment => segment.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO policy paths must be relative to the selected User or Machine GPT folder and cannot contain traversal or reserved file names.'), changed: false };
          }
          const decodedContent = decodeBase64Bytes(updateArguments.contentBase64);
          if (!decodedContent || decodedContent.length > 3_000_000) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The policy content must be canonical Base64 and no larger than 3 MB.'), changed: false };
          }
          const registryPolicyPath = (updateArguments.category === 'user' ? 'User/Registry.pol' : 'Machine/Registry.pol');
          const isRegistryPolicyFile = path.toLowerCase() === registryPolicyPath.toLowerCase();
          let extensionAttribute: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames' | null = null;
          let extensionEnabled = false;
          if (isRegistryPolicyFile) {
            if (!isValidRegistryPolicyFile(decodedContent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Registry.pol does not conform to the MS-GPREG version 1 message syntax.'), changed: false };
            }
            extensionAttribute = updateArguments.category === 'user'
              ? 'gPCUserExtensionNames' : 'gPCMachineExtensionNames';
            extensionEnabled = decodedContent.length > 8;
          }
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const currentVersion = versionAttribute?.value;
          if (typeof currentVersion !== 'number' || !Number.isInteger(currentVersion)
            || currentVersion < 0 || currentVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPC versionNumber is missing or invalid.'), changed: false };
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const gptIniPath = 'Policies/' + guidWithBraces + '/GPT.INI';
          const gptIniFile = sysvol.files[gptIniPath];
          const gptIniContent = gptIniFile?.contentBase64 ? decodeBase64Utf8(gptIniFile.contentBase64) : null;
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          if (!gptIniFile || gptIniFile.contentRef || !iniMatch || Number(iniMatch[1]) !== currentVersion
            || gptIniFile.version !== currentVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy updates are blocked until repaired.'), changed: false };
          }
          const versionPath = getDirectoryAttributeObjectTypePath(gpo, 'versionNumber');
          const permission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.WriteProperty, undefined, versionPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the GPC versionNumber attribute.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          let extensionListChanged = false;
          if (extensionAttribute) {
            const extensionPath = getDirectoryAttributeObjectTypePath(gpo, extensionAttribute);
            const extensionPermission = checkAccess(current, writer.replica, gpo,
              DirectoryAccessMask.WriteProperty, undefined, extensionPath);
            if (!extensionPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on the GPC ' + extensionAttribute + ' attribute.',
                extensionPermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const extensionUpdate = updateGpoExtensionNames(gpo, extensionAttribute, updateArguments.category, extensionEnabled);
            if (!extensionUpdate.ok) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO extension list is malformed; the Registry policy update was aborted.'), changed: false };
            }
            extensionListChanged = extensionUpdate.changed;
          }
          // MS-GPOL stores the User version in the upper 16 bits and the
          // Computer version in the lower 16 bits. A counter that wraps to
          // zero is reset to one (MS-GPOL 3.3.4.5 / 3.3.5.4).
          const userVersion = Math.floor(currentVersion / 0x10000);
          const computerVersion = currentVersion & 0xffff;
          const incrementVersion = (version: number) => {
            const next = (version + 1) & 0xffff;
            return next === 0 ? 1 : next;
          };
          const nextUserVersion = updateArguments.category === 'user'
            ? incrementVersion(userVersion) : userVersion;
          const nextComputerVersion = updateArguments.category === 'computer'
            ? incrementVersion(computerVersion) : computerVersion;
          const nextVersion = nextUserVersion * 0x10000 + nextComputerVersion;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const relativeFilePath = 'Policies/' + guidWithBraces + '/' + path;
          sysvol.files[relativeFilePath] = {
            path: relativeFilePath,
            contentBase64: updateArguments.contentBase64,
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.files[gptIniPath] = {
            path: gptIniPath,
            contentBase64: encodeBase64('[General]\r\nVersion=' + nextVersion + '\r\n'),
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.version += 1;
          gpo.attributes.versionNumber = integerValue(nextVersion);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':versionnumber';
          const previous = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'versionNumber',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          if (extensionAttribute && extensionListChanged) {
            const extensionMetadataKey = gpo.id + ':' + extensionAttribute.toLowerCase();
            const previousExtension = writer.replica.attributeReplicationMetadata[extensionMetadataKey];
            allocator.value += 1;
            writer.replica.attributeReplicationMetadata[extensionMetadataKey] = {
              objectId: gpo.id,
              attributeName: extensionAttribute,
              version: (previousExtension?.version || 0) + 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: allocator.value,
              localUsn: allocator.value
            };
          }
          gpo.usnChanged = allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.policy.updated', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            category: updateArguments.category,
            relativePath: path,
            gpcVersion: nextVersion,
            sysvolPath: relativeFilePath,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                category: updateArguments.category,
                relativePath: path,
                gpcVersion: nextVersion,
                gPCUserExtensionNames: gpo.attributes.gPCUserExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gPCMachineExtensionNames: gpo.attributes.gPCMachineExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gptIniPath,
                gptIniContentBase64: sysvol.files[gptIniPath].contentBase64,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO policy update could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.scope.options.update') {
      const optionsArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== optionsArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: optionsArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Block Inheritance changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[optionsArguments.scopeObjectId];
          if (!scope || scope.lifecycle !== 'live'
            || !scope.objectClasses.some(name => ['domaindns', 'organizationalunit'].includes(name.toLowerCase()))) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'Block Inheritance is supported only on Domain and Organizational Unit scopes.'), changed: false };
          }
          const optionsPath = getDirectoryAttributeObjectTypePath(scope, 'gPOptions');
          if (!optionsPath.length) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The gPOptions attribute is missing from the supported Directory Schema catalog.'), changed: false };
          const permission = checkAccess(current, writer.replica, scope,
            DirectoryAccessMask.WriteProperty, undefined, optionsPath);
          if (!permission.granted) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Changing Block Inheritance requires Write Property permission on gPOptions.',
            permission.result as unknown as Record<string, unknown>), changed: false };
          const previousOptions = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
          if (typeof previousOptions !== 'number' || !Number.isInteger(previousOptions)
            || previousOptions < 0 || previousOptions > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The scope gPOptions value is invalid.'), changed: false };
          }
          const nextOptions = (previousOptions & ~1) | (optionsArguments.blockInheritance ? 1 : 0);
          if (nextOptions === previousOptions) {
            return { value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: previousOptions,
              blockInheritance: (previousOptions & 1) !== 0, changed: false
            }, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          scope.attributes.gPOptions = integerValue(nextOptions);
          scope.modifiedAt = now;
          scope.usnChanged = ++allocator.value;
          const metadataKey = scope.id + ':gpoptions';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: scope.id,
            attributeName: 'gPOptions',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now,
            'directory.gpo.scope.options.updated', {
              scopeObjectId: scope.id,
              previousOptions,
              gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance
            }, writer.dc.id);
          return {
            value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance, changed: true
            }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy scope options could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.status.update') {
      const statusArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== statusArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: statusArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO status changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[statusArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const flagsPath = getDirectoryAttributeObjectTypePath(gpo, 'flags');
          if (!flagsPath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The flags attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, gpo,
            DirectoryAccessMask.WriteProperty, undefined, flagsPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Changing GPO status requires Write Property permission on the flags attribute.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const previousFlags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value;
          if (typeof previousFlags !== 'number' || !Number.isInteger(previousFlags)
            || previousFlags < 0 || previousFlags > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO flags attribute is missing or invalid.'), changed: false };
          }
          // Only bits 0 and 1 are defined by MS-GPOL. Preserve any
          // implementation-specific bits so changing one known state does
          // not silently destroy flags owned by a future extension.
          const nextFlags = ((previousFlags & ~3)
            | (statusArguments.userDisabled ? 1 : 0)
            | (statusArguments.computerDisabled ? 2 : 0)) >>> 0;
          if (nextFlags === previousFlags) {
            return {
              value: { ok: true, result: {
                gpoObjectId: gpo.id, flags: previousFlags,
                userDisabled: (previousFlags & 1) !== 0,
                computerDisabled: (previousFlags & 2) !== 0,
                changed: false
              }, directoryRevision: current.runtimeState.directoryRevision },
              changed: false
            };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          gpo.attributes.flags = integerValue(nextFlags);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':flags';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'flags',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.status.updated', {
            gpoObjectId: gpo.id,
            previousFlags,
            flags: nextFlags,
            userDisabled: statusArguments.userDisabled,
            computerDisabled: statusArguments.computerDisabled
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                flags: nextFlags,
                userDisabled: statusArguments.userDisabled,
                computerDisabled: statusArguments.computerDisabled,
                changed: true
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The GPO status could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.copy') {
      const copyArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== copyArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: copyArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO copying requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const source = writer.replica.objects[copyArguments.sourceGpoObjectId];
          if (!source || source.lifecycle !== 'live'
            || !source.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The source Group Policy Container does not exist.'), changed: false };
          }
          const sourceRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadProperty);
          const sourceControlRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadControl);
          if (!sourceRead.granted || !sourceControlRead.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Copying a GPO requires Read Property and Read Control on the source Group Policy Container.',
              { readProperty: sourceRead.result, readControl: sourceControlRead.result }), changed: false };
          }
          const sourceFunctionalityVersion = source.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          const sourceFlags = source.attributes.flags?.find(value => value.type === 'integer')?.value;
          const sourceDescriptor = source.securityDescriptorId
            ? writer.replica.securityDescriptors[source.securityDescriptorId] : undefined;
          if (sourceFunctionalityVersion !== 2 || typeof sourceFlags !== 'number'
            || !Number.isInteger(sourceFlags) || sourceFlags < 0 || sourceFlags > 0xffffffff
            || !sourceDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO functionality version, flags or Security Descriptor is invalid.'), changed: false };
          }
          const policies = source.parentId ? writer.replica.objects[source.parentId] : undefined;
          if (!policies || policies.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild,
            'f30e3bc2-9ff0-11d1-b603-0000f80367c1');
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.',
              createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const displayName = copyArguments.displayName.trim();
          if (Object.values(writer.replica.objects).some(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()))) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'A Group Policy Object with this display name already exists.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND',
            'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const sourceGuid = '{' + source.objectGuid.toUpperCase() + '}';
          const sourcePrefix = 'Policies/' + sourceGuid + '/';
          const sourceFiles = Object.entries(sysvol.files)
            .filter(([path]) => path.toLowerCase().startsWith(sourcePrefix.toLowerCase()));
          const gptIni = sourceFiles.find(([path]) => path.toLowerCase() === (sourcePrefix + 'GPT.INI').toLowerCase());
          if (!gptIni) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The source GPO has no GPT.INI file in the active SYSVOL Replica.'), changed: false };
          const sourceVersion = source.attributes.versionNumber?.find(value => value.type === 'integer')?.value;
          if (typeof sourceVersion !== 'number' || !Number.isInteger(sourceVersion)
            || sourceVersion < 0 || sourceVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO versionNumber attribute is missing or invalid.'), changed: false };
          }
          if (typeof gptIni[1].contentBase64 !== 'string') {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPT.INI content is missing.'), changed: false };
          }
          const gptBytes = decodeBase64Bytes(gptIni[1].contentBase64);
          const gptText = gptBytes ? new TextDecoder().decode(gptBytes) : '';
          const gptMatch = /^\[General\]\r?\nVersion=(\d+)\r?\n?$/.exec(gptText);
          if (!gptMatch || Number(gptMatch[1]) !== sourceVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPC versionNumber and GPT.INI Version do not match.'), changed: false };
          }
          let totalBytes = 0;
          const copiedFiles: Array<{ relativePath: string; contentBase64: string; version: number }> = [];
          const seenRelativePaths = new Set<string>();
          for (const [path, file] of sourceFiles) {
            const relativePath = path.slice(sourcePrefix.length);
            const normalizedPath = relativePath.toLowerCase();
            if (!relativePath || relativePath.split('/').some(segment =>
              !segment || segment === '.' || segment === '..' || segment.includes('\\'))
              || seenRelativePaths.has(normalizedPath)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains an unsafe or duplicate case-insensitive relative path.'), changed: false };
            }
            seenRelativePaths.add(normalizedPath);
            if (typeof file.contentBase64 !== 'string' || typeof file.version !== 'number'
              || !Number.isInteger(file.version) || file.version < 0) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains missing content or invalid file metadata.'), changed: false };
            }
            const bytes = decodeBase64Bytes(file.contentBase64);
            if (!bytes) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source SYSVOL file tree contains non-canonical Base64 content.'), changed: false };
            if ((normalizedPath === 'user/registry.pol' || normalizedPath === 'machine/registry.pol')
              && !isValidRegistryPolicyFile(bytes)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source GPO contains a Registry.pol file that does not conform to MS-GPREG.'), changed: false };
            }
            totalBytes += bytes.length;
            if (totalBytes > 20_000_000 || copiedFiles.length >= 2048) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED',
                'The source GPO exceeds the supported copy limits (20 MB / 2048 files).'), changed: false };
            }
            copiedFiles.push({
              relativePath,
              contentBase64: relativePath.toLowerCase() === 'gpt.ini'
                ? encodeBase64('[General]\r\nVersion=0\r\n') : file.contentBase64,
              version: relativePath.toLowerCase() === 'gpt.ini' ? 0 : file.version
            });
          }
          if (!copiedFiles.some(file => file.relativePath.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO file tree does not contain a valid GPT.INI entry.'), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const destinationPrefix = 'Policies/' + guidWithBraces + '/';
          const guidCollision = Object.values(writer.replica.objects).some(object =>
            object.objectGuid.toLowerCase() === guid)
            || Object.keys(sysvol.files).some(path => path.toLowerCase().startsWith(destinationPrefix.toLowerCase()));
          if (guidCollision) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'The generated GPO identifier already exists in the Directory or SYSVOL.'), changed: false };
          }
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const copiedAttributes: DirectoryObjectRecord['attributes'] = {
            displayName: stringValue(displayName),
            gPCFileSysPath: stringValue(domainPath),
            versionNumber: integerValue(0),
            gPCFunctionalityVersion: integerValue(2),
            flags: integerValue(sourceFlags)
          };
          for (const attribute of ['description', 'gPCUserExtensionNames', 'gPCMachineExtensionNames'] as const) {
            const values = source.attributes[attribute];
            if (values) copiedAttributes[attribute] = structuredClone(values);
          }
          const copied = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, now,
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, copiedAttributes,
            { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          const targetDescriptor = copied.securityDescriptorId
            ? writer.replica.securityDescriptors[copied.securityDescriptorId] : undefined;
          if (!targetDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The newly created GPO has no Security Descriptor.'), changed: false };
          }
          writer.replica.securityDescriptors[targetDescriptor.id] = {
            ...structuredClone(sourceDescriptor),
            id: targetDescriptor.id,
            revision: 1,
            sacl: canReadSacl() ? structuredClone(sourceDescriptor.sacl) : []
          };
          for (const [attribute, values] of Object.entries(copiedAttributes)) {
            const metadataKey = copied.id + ':' + attribute.toLowerCase();
            writer.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: copied.id,
              attributeName: attribute,
              version: 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: copied.usnChanged,
              localUsn: copied.usnChanged
            };
          }
          const copiedPaths: string[] = [];
          for (const file of copiedFiles) {
            const path = sourcePrefix.replace(sourceGuid, guidWithBraces) + file.relativePath;
            sysvol.files[path] = {
              path,
              contentBase64: file.contentBase64,
              version: file.version,
              modifiedAt: now
            };
            copiedPaths.push(path);
          }
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.copied', {
            sourceGpoObjectId: source.id,
            gpoObjectId: copied.id,
            sourceObjectGuid: source.objectGuid,
            objectGuid: copied.objectGuid,
            displayName,
            copiedSysvolPaths: copiedPaths,
            copiedLinkCount: 0,
            versionNumber: 0,
            flags: copied.attributes.flags?.[0]?.value ?? 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                sourceGpoObjectId: source.id,
                object: copied,
                copiedSysvolPaths: copiedPaths,
                copiedLinkCount: 0,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy Object could not be copied.');
      }
    }

    if (parsed.data.operation === 'gpo.delete') {
      const deleteArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== deleteArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: deleteArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO deletion requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[deleteArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const gpoParent = gpo.parentId ? writer.replica.objects[gpo.parentId] : undefined;
          const deleteObjectPermission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.Delete);
          const deleteChildPermission = gpoParent
            ? checkAccess(current, writer.replica, gpoParent, DirectoryAccessMask.DeleteChild,
              'f30e3bc2-9ff0-11d1-b603-0000f80367c1')
            : { granted: false };
          if (!deleteObjectPermission.granted && !deleteChildPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Deleting a GPO requires Delete on the Group Policy Container or Delete Child for groupPolicyContainer on its parent.',
              { deleteObject: deleteObjectPermission.result, deleteChild: deleteChildPermission.result }), changed: false };
          }
          const relatedLinks = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.targetObjectId === gpo.id);
          for (const link of relatedLinks) {
            const scope = writer.replica.objects[link.sourceObjectId];
            if (!scope || scope.lifecycle !== 'live') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A GPO link references a missing or deleted scope; deletion was aborted.'), changed: false };
            }
            const path = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
            const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty, undefined, path);
            if (!permission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Removing this GPO requires Write Property permission on gPLink at every linked scope.', {
                scopeObjectId: scope.id,
                accessCheck: permission.result
              }), changed: false };
            }
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const prefix = 'Policies/' + guidWithBraces + '/';
          const ownedPaths = Object.keys(sysvol.files).filter(path => path.toLowerCase().startsWith(prefix.toLowerCase()));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const link of relatedLinks) {
            delete writer.replica.linkedValues[link.id];
            allocator.value += 1;
          }
          const now = this.now();
          gpo.lifecycle = 'deleted';
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          for (const path of ownedPaths) delete sysvol.files[path];
          if (ownedPaths.length) sysvol.version += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.deleted', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            displayName: gpo.attributes.displayName?.find(value => value.type === 'string')?.value || gpo.rdnValue,
            removedLinkIds: relatedLinks.map(link => link.id),
            removedSysvolPaths: ownedPaths,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                removedLinkCount: relatedLinks.length,
                removedSysvolFileCount: ownedPaths.length,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be deleted.');
      }
    }

    if (parsed.data.operation === 'gpo.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO creation requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const displayName = createArguments.displayName.trim();
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const policies = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live' && object.rdnValue.toLowerCase() === 'policies'
            && !!object.parentId && writer.replica.objects[object.parentId]?.rdnValue.toLowerCase() === 'system');
          if (!policies) return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          const existing = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()));
          if (existing) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A Group Policy Object with this display name already exists.'), changed: false };
          const classGuid = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1';
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild, classGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, this.now(),
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, {
              displayName: stringValue(displayName),
              gPCFileSysPath: stringValue(domainPath),
              versionNumber: integerValue(0),
              gPCFunctionalityVersion: integerValue(2),
              flags: integerValue(0)
            }, { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          addDefaultGpoApplyAce(writer.replica, object);
          const relativePath = 'Policies/' + guidWithBraces + '/GPT.INI';
          sysvol.files[relativePath] = {
            path: relativePath,
            contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
            version: 0,
            modifiedAt: this.now()
          };
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.gpo.created', {
            gpoObjectId: object.id,
            objectGuid: object.objectGuid,
            displayName,
            sysvolPath: relativePath,
            versionNumber: 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: { object, sysvolFiles: [sysvol.files[relativePath]], sysvolReplicaVersion: sysvol.version },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be created.');
      }
    }

    if (parsed.data.operation === 'gpo.link.mutate') {
      const argumentsValue = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== argumentsValue.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: argumentsValue.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO link writes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[argumentsValue.scopeObjectId];
          const gpo = writer.replica.objects[argumentsValue.gpoObjectId];
          if (!scope || scope.lifecycle !== 'live' || !gpo || gpo.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The GPO or target scope does not exist on the active Domain Controller.'), changed: false };
          }
          if (scope.partitionId !== writer.replica.partitionId || gpo.partitionId !== writer.replica.partitionId) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO links must target objects in the same Domain Naming Context.'), changed: false };
          }
          const scopeClasses = scope.objectClasses.map(value => value.toLowerCase());
          if (!scopeClasses.includes('domaindns') && !scopeClasses.includes('organizationalunit')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'GPO links currently support Domain and OU scopes. AD Sites are not implemented yet.'), changed: false };
          }
          if (!gpo.objectClasses.some(value => value.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The target object is not a Group Policy Container.'), changed: false };
          }
          const gPLinkObjectTypePath = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
          if (!gPLinkObjectTypePath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The gPLink attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty,
            undefined, gPLinkObjectTypePath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the gPLink attribute of the target scope.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const links = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
            .sort((a, b) => (a.order || 1) - (b.order || 1));
          const existing = links.find(link => link.targetObjectId === gpo.id);
          const action = argumentsValue.action;
          if (action === 'link' && existing) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The GPO is already linked to this scope.'), changed: false };
          }
          if (action !== 'link' && !existing) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested GPO link does not exist.'), changed: false };
          }
          if (action === 'link' && links.length >= 4096) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'The target scope has reached the supported GPO link limit.'), changed: false };
          }
          const currentOrder = existing ? (existing.order || 1) : undefined;
          const requestedOrder = argumentsValue.order ?? (action === 'link' ? links.length + 1 : currentOrder || 1);
          const maximumOrder = action === 'link' ? links.length + 1 : links.length;
          if (requestedOrder < 1 || requestedOrder > maximumOrder) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The requested GPO link order is outside the valid range.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const originalOptions = existing?.options || 0;
          const originalOrders = new Map(links.map(link => [link.id, link.order || 1]));
          if (action === 'unlink') {
            delete writer.replica.linkedValues[existing!.id];
            allocator.value += 1;
            links.splice(links.findIndex(link => link.id === existing!.id), 1);
          } else if (action === 'link') {
            const flags = (argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0);
            addLinkedValue(writer.replica, writer.replica.partitionId, writer.replica.invocationId, allocator,
              scope.id, gpo.id, 'gpo-link', { order: requestedOrder, flags });
            const created = Object.values(writer.replica.linkedValues).find(link =>
              link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id)!;
            links.splice(requestedOrder - 1, 0, created);
          } else {
            const flags = ((argumentsValue.enabled ?? ((existing!.options || 0) & 1) === 0) ? 0 : 1)
              | ((argumentsValue.enforced ?? ((existing!.options || 0) & 2) !== 0) ? 2 : 0);
            existing!.options = flags;
            const oldIndex = links.findIndex(link => link.id === existing!.id);
            links.splice(oldIndex, 1);
            links.splice(requestedOrder - 1, 0, existing!);
          }
          for (let index = 0; index < links.length; index += 1) {
            const link = links[index];
            const order = index + 1;
            const flags = link.options || 0;
            const isNewLink = action === 'link' && link.targetObjectId === gpo.id;
            const optionsChanged = link.id === existing?.id && action === 'update' && originalOptions !== flags;
            const changed = !isNewLink && (originalOrders.get(link.id) !== order || optionsChanged);
            if (changed) {
              link.order = order;
              link.version += 1;
              link.originatingUsn = ++allocator.value;
            }
            // Options are encoded as bit 0 = disabled and bit 1 = enforced.
            link.options = flags;
          }
          writer.replica.highestCommittedUsn = Math.max(writer.replica.highestCommittedUsn, allocator.value);
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          const eventType = action === 'link' ? 'directory.gpo.linked'
            : action === 'unlink' ? 'directory.gpo.unlinked' : 'directory.gpo.link.updated';
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            scopeObjectId: scope.id,
            gpoObjectId: gpo.id,
            action,
            order: action === 'unlink' ? null : requestedOrder,
            options: action === 'unlink' ? null : (action === 'link'
              ? ((argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0))
              : (existing!.options || 0))
          }, writer.dc.id);
          const resultLink = Object.values(writer.replica.linkedValues).find(link =>
            link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id);
          return {
            value: {
              ok: true,
              result: { action, scopeObjectId: scope.id, gpoObjectId: gpo.id, link: resultLink || null },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO link mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, createArguments.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const objectClass = createArguments.objectClass;
          const classDefinition = DIRECTORY_CLASS_CATALOG[objectClass];
          const parent = writer.replica.objects[createArguments.parentObjectId];
          if (!parent || parent.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The parent Directory Object does not exist or is deleted.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, parent, DirectoryAccessMask.CreateChild, classDefinition.schemaIdGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission on the parent object.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          if (!classDefinition.systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected parent object is not an allowed superior for the ' + objectClass + ' object class.'), changed: false };
          }
          const rdnAttribute = classDefinition.rdnAttribute;
          const rdnValue = createArguments.rdnValue.trim();
          if (!rdnValue || Array.from(rdnValue).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The RDN value contains invalid control characters.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(createArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const classAttributeValidation = validateDirectoryClassAttributeChanges(objectClass, attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          const requiredAccount = objectClass === 'user' || objectClass === 'group' || objectClass === 'computer';
          if (Object.values(writer.replica.objects).some(object => object.lifecycle === 'live'
            && object.parentId === parent.id
            && object.rdnAttribute.toLowerCase() === rdnAttribute.toLowerCase()
            && object.rdnValue.toLowerCase() === rdnValue.toLowerCase())) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A child object with this RDN already exists.'), changed: false };
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, createArguments.partitionId, attributes);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };

          const classes = classDefinition.objectClasses;
          const systemAttributes = { ...attributes };
          systemAttributes.name = stringValue(rdnValue);
          systemAttributes[rdnAttribute.toLowerCase()] = stringValue(rdnValue);
          if (objectClass === 'user' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(512);
          if (objectClass === 'user' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(513);
          if (objectClass === 'computer' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(4096);
          if (objectClass === 'computer' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(515);
          if (objectClass === 'group' && !systemAttributes.groupType) systemAttributes.groupType = integerValue(-2147483646);
          if (objectClass === 'group') {
            const groupType = systemAttributes.groupType?.find(value => value.type === 'integer');
            if (groupType?.type !== 'integer' || !groupTypeInfoFromValue(groupType.value)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The groupType must define exactly one supported Global, Universal or Domain Local scope.'), changed: false };
            }
          } else if (systemAttributes.groupType) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'groupType can only be assigned to a Group object.'), changed: false };
          }
          if (objectClass !== 'user' && objectClass !== 'computer' && systemAttributes.primaryGroupID) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID is only valid on User and Computer objects.'), changed: false };
          }
          if (objectClass === 'user' || objectClass === 'computer') {
            const primaryGroupValue = systemAttributes.primaryGroupID?.find(value => value.type === 'integer');
            const defaultPrimaryGroupRid = objectClass === 'user' ? 513 : 515;
            if (authContext && primaryGroupValue?.type === 'integer'
              && primaryGroupValue.value !== defaultPrimaryGroupRid) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated object creation currently supports only the default primary group.'), changed: false };
            }
            const primaryGroup = primaryGroupValue?.type === 'integer'
              ? findPrimaryGroupByRid(writer.replica, writer.domain.domainSid, primaryGroupValue.value)
              : null;
            const primaryGroupType = primaryGroup ? groupTypeInfo(primaryGroup) : null;
            if (!primaryGroup || !primaryGroupType || primaryGroupType.scope !== 'global' || !primaryGroupType.securityEnabled) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID must reference an existing security-enabled Global Group in this Domain.'), changed: false };
            }
          }

          let objectSid: string | undefined;
          if (requiredAccount) {
            const rid = writer.domain.ridAllocation.nextRid;
            if (rid > (writer.domain.ridAllocation.poolEnd || 0xffffffff)) {
              return { value: failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID allocation pool is exhausted.'), changed: false };
            }
            objectSid = writer.domain.domainSid + '-' + rid;
            writer.domain.ridAllocation.nextRid = rid + 1;
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(
            writer.replica,
            createArguments.partitionId,
            writer.domain.domainSid,
            this.now(),
            allocator,
            classDefinition.objectClasses,
            rdnAttribute,
            rdnValue,
            parent,
            systemAttributes,
            {
              ...(objectSid ? { objectSid } : {}),
              ...(authContext?.principalSid ? {
                ownerSid: authContext.tokenSids.some(sid => sid.toUpperCase() === (writer.domain.domainSid + '-512').toUpperCase())
                  ? writer.domain.domainSid + '-512'
                  : authContext.principalSid
              } : {}),
              ...(authContext?.principalObjectId && writer.replica.objects[authContext.principalObjectId]
                ? {
                  groupSid: writer.domain.domainSid + '-' + (primaryGroupIdOf(writer.replica.objects[authContext.principalObjectId]) ?? 512)
                }
                : {})
            }
          );
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.created', {
            objectId: object.id,
            partitionId: object.partitionId,
            objectClass,
            distinguishedName: object.distinguishedName
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, writer.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be created.');
      }
    }

    if (parsed.data.operation === 'object.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[updateArguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          const object = located.object;
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          if (object.lifecycle !== 'live' || object.namingContextRoot) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Deleted objects and Naming Context roots cannot be updated through object.update.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(updateArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const structuralClass = getStructuralDirectoryClass(object);
          if (!structuralClass) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Updates for this Directory Object class are not implemented by the current Schema Catalog.'), changed: false };
          }
          const classAttributeValidation = validateDirectoryClassAttributeChanges(structuralClass, attributes, object.attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'primaryGroupID')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Use object.primary-group.set to change primaryGroupID so the referenced Group is validated.'), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'groupType')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Changing group scope is not supported by object.update; create a Group with its intended scope.'), changed: false };
          }
          for (const attributeName of Object.keys(attributes)) {
            const attributePermission = checkAccess(
              current,
              located.replica,
              object,
              DirectoryAccessMask.WriteProperty,
              undefined,
              getDirectoryAttributeObjectTypePath(object, attributeName)
            );
            if (!attributePermission.granted) {
              return { value: failure(
                'DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on attribute ' + attributeName + '.',
                { attributeName, accessCheck: attributePermission.result }
              ), changed: false };
            }
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, attributes, object.id);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const [attributeName, values] of Object.entries(attributes)) {
            const key = attributeName.toLowerCase();
            const existing = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
            if (!values.length) {
              if (existing) delete object.attributes[existing];
            } else {
              object.attributes[attributeName] = structuredClone(values);
            }
            const metadataKey = object.id + ':' + key;
            const previous = located.replica.attributeReplicationMetadata[metadataKey];
            const usn = ++allocator.value;
            located.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: object.id,
              attributeName,
              version: (previous?.version || 0) + 1,
              originatingChangeTime: this.now(),
              originatingInvocationId: located.replica.invocationId,
              originatingUsn: usn,
              localUsn: usn
            };
          }
          object.modifiedAt = this.now();
          object.usnChanged = allocator.value;
          located.replica.highestCommittedUsn = allocator.value;
          located.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.updated', {
            objectId: object.id,
            partitionId: object.partitionId,
            attributes: Object.keys(attributes)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, located.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be updated.');
      }
    }

    if (parsed.data.operation === 'group.member.add' || parsed.data.operation === 'group.member.remove') {
      const membershipRequest = parsed.data;
      const membershipArguments = membershipRequest.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== membershipArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: membershipArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.groupId]);
          const group = groupReplica?.objects[membershipArguments.groupId];
          if (!groupReplica || !group) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group does not exist.'), changed: false };
          const memberReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.memberId]);
          const member = memberReplica?.objects[membershipArguments.memberId];
          if (!memberReplica || !member) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group member does not exist.'), changed: false };
          if (groupReplica.id !== memberReplica.id || group.partitionId !== member.partitionId) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Cross-Naming-Context and cross-Domain group membership is not supported in Directory Engine v1.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The source object must be a live Group.'), changed: false };
          }
          if (member.lifecycle !== 'live') return { value: failure('DIRECTORY_NOT_FOUND', 'A deleted Directory Object cannot be added to or removed from a Group.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, groupReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== groupReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const membershipPermission = checkAccess(current, groupReplica, group, DirectoryAccessMask.WriteProperty);
          if (!membershipPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the Group.', membershipPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const parentGroupType = groupTypeInfo(group);
          if (!parentGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The Group has an invalid or unsupported groupType.'), changed: false };
          const memberIsGroup = member.objectClasses.includes('group');
          const memberIsUserOrComputer = isUserOrComputer(member);
          if (member.objectClasses.includes('foreignSecurityPrincipal')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Foreign Security Principal membership requires Trust and SID resolution, which are not implemented yet.'), changed: false };
          }
          if (!memberIsGroup && !memberIsUserOrComputer) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Group can contain only User, Computer or Group security principals in this phase.'), changed: false };
          }
          if (memberIsGroup) {
            const memberGroupType = groupTypeInfo(member);
            if (!memberGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group has an invalid or unsupported groupType.'), changed: false };
            if (!groupScopeAllowsMember(parentGroupType.scope, memberGroupType.scope)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group scope is not permitted by the target Group scope.'), changed: false };
            }
          }
          const existingLink = Object.values(groupReplica.linkedValues).find(link =>
            link.kind === 'member' && link.sourceObjectId === group.id && link.targetObjectId === member.id
          );
          if (membershipRequest.operation === 'group.member.add') {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already a member through primaryGroupID; a duplicate member link is not created.'), changed: false };
            }
            if (existingLink) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already present in the Group member link.'), changed: false };
            if (memberIsGroup && wouldCreateGroupCycle(groupReplica, group.id, member.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Adding this nested Group would create a membership cycle or exceed the maximum nesting depth.'), changed: false };
            }
            const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
              .filter(replica => replica.domainControllerId === writer.dc.id)
              .map(replica => replica.highestCommittedUsn)) };
            addLinkedValue(groupReplica, groupReplica.partitionId, groupReplica.invocationId, allocator, group.id, member.id, 'member');
            synchronizeDirectoryUsn(current, writer.dc.id, allocator);
            current.runtimeState.directoryRevision += 1;
            current.metadata.runtimeRevision += 1;
            const link = Object.values(groupReplica.linkedValues).find(candidate =>
              candidate.kind === 'member' && candidate.sourceObjectId === group.id && candidate.targetObjectId === member.id
            )!;
            appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.added', {
              groupId: group.id, memberId: member.id, linkedValueId: link.id
            }, writer.dc.id);
            return {
              value: { ok: true, result: { groupId: group.id, memberId: member.id, linkedValueId: link.id }, directoryRevision: current.runtimeState.directoryRevision },
              changed: true
            };
          }
          if (!existingLink) {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The member belongs to this Group through primaryGroupID. Change its primary Group before removing that membership.'), changed: false };
            }
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested member link does not exist.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          delete groupReplica.linkedValues[existingLink.id];
          allocator.value += 1;
          groupReplica.highestCommittedUsn = allocator.value;
          groupReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.removed', {
            groupId: group.id, memberId: member.id, linkedValueId: existingLink.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: { groupId: group.id, memberId: member.id, removedLinkedValueId: existingLink.id }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group membership change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.primary-group.set') {
      const primaryGroupArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== primaryGroupArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: primaryGroupArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const objectReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.objectId]);
          const object = objectReplica?.objects[primaryGroupArguments.objectId];
          if (!objectReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target User or Computer does not exist.'), changed: false };
          }
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.groupId]);
          const group = groupReplica?.objects[primaryGroupArguments.groupId];
          if (!groupReplica || !group || groupReplica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The primary Group must exist in the same Domain Naming Context.'), changed: false };
          }
          if (!isUserOrComputer(object)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID can only be assigned to a User or Computer object.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The primary Group must be a live Group object.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, objectReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const primaryGroupPermission = checkAccess(current, objectReplica, object, DirectoryAccessMask.WriteProperty);
          if (!primaryGroupPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the User or Computer.', primaryGroupPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const groupType = groupTypeInfo(group);
          const groupRid = groupRidForDomain(group, writer.domain.domainSid);
          if (!groupType || groupType.scope !== 'global' || !groupType.securityEnabled || groupRid == null) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A primary Group must be a security-enabled Global Group in the same Domain.'), changed: false };
          }
          const previousPrimaryGroupId = primaryGroupIdOf(object);
          if (previousPrimaryGroupId === groupRid) {
            return { value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          object.attributes.primaryGroupID = integerValue(groupRid);
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          const metadataKey = object.id + ':primarygroupid';
          const previous = objectReplica.attributeReplicationMetadata[metadataKey];
          objectReplica.attributeReplicationMetadata[metadataKey] = {
            objectId: object.id,
            attributeName: 'primaryGroupID',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: this.now(),
            originatingInvocationId: objectReplica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          objectReplica.highestCommittedUsn = allocator.value;
          objectReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.primary-group.changed', {
            objectId: object.id, previousPrimaryGroupId, primaryGroupId: groupRid, groupId: group.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The primary Group change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.ace.add'
      || parsed.data.operation === 'security-descriptor.ace.remove'
      || parsed.data.operation === 'security-descriptor.control-flags.set'
      || parsed.data.operation === 'security-descriptor.owner.take') {
      const aclRequest = parsed.data;
      const objectId = aclRequest.arguments.objectId;
      const expectedRevision = aclRequest.arguments.expectedRevision;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const replica = Object.values(current.runtimeState.directoryReplicas)
            .find(candidate => !!candidate.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== replica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? replica.securityDescriptors[object.securityDescriptorId]
            : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.'), changed: false };
          const takingOwnership = aclRequest.operation === 'security-descriptor.owner.take';
          // This operation deliberately has no target SID parameter. WinLab
          // does not model owner-enabled group attributes or restore privilege.
          if (takingOwnership && !authContext) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
          }
          const aclPermission = checkAccess(current, replica, object,
            takingOwnership ? DirectoryAccessMask.WriteOwner : DirectoryAccessMask.WriteDacl);
          if (!aclPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              takingOwnership ? 'The authenticated principal lacks WRITE_OWNER permission on this object.'
                : 'The authenticated principal lacks WRITE_DAC permission on this object.',
              aclPermission.result as unknown as Record<string, unknown>), changed: false };
          }

          let eventType: string;
          let eventPayload: Record<string, unknown>;
          if (aclRequest.operation === 'security-descriptor.owner.take') {
            if (!authContext || !authContext.principalSid) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
            }
            const previousOwnerSid = descriptor.ownerSid;
            const ownerSid = authContext.principalSid;
            if (previousOwnerSid?.toUpperCase() === ownerSid.toUpperCase()) {
              return { value: { ok: true, result: canReadDescriptor(current, replica, object)
                ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true },
                directoryRevision: current.runtimeState.directoryRevision }, changed: false };
            }
            descriptor.ownerSid = ownerSid;
            eventType = 'directory.security-descriptor.owner.changed';
            eventPayload = { objectId, previousOwnerSid: previousOwnerSid || null, ownerSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.add') {
            const args = aclRequest.arguments;
            if (args.section === 'dacl' && args.ace.aceType === 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Audit ACEs belong in the SACL, not the DACL.'), changed: false };
            }
            if (args.section === 'sacl' && args.ace.aceType !== 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The SACL accepts audit ACEs only.'), changed: false };
            }
            if (args.section === 'sacl' && !descriptor.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT must be enabled before adding an audit ACE.'), changed: false };
            }
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const index = args.index ?? entries.length;
            if (index > entries.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The ACE insertion index is outside the explicit ACL.'), changed: false };
            }
            entries.splice(index, 0, args.ace);
            eventType = 'directory.security-descriptor.ace.added';
            eventPayload = { objectId, section: args.section, index, aceType: args.ace.aceType, trusteeSid: args.ace.trusteeSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.remove') {
            const args = aclRequest.arguments;
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const ace = entries[args.index];
            if (!ace) return { value: failure('DIRECTORY_NOT_FOUND', 'The requested explicit ACE index does not exist.'), changed: false };
            if (ace.inherited) return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Inherited ACEs are projections and cannot be removed from the persisted Security Descriptor.'), changed: false };
            entries.splice(args.index, 1);
            eventType = 'directory.security-descriptor.ace.removed';
            eventPayload = { objectId, section: args.section, index: args.index, aceType: ace.aceType, trusteeSid: ace.trusteeSid };
          } else {
            const args = aclRequest.arguments;
            const saclFlagsChanged = ['SACL_PRESENT', 'SACL_PROTECTED'].some(flag =>
              args.controlFlags.includes(flag as typeof args.controlFlags[number]) !== descriptor.controlFlags.includes(flag));
            if (saclFlagsChanged && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Changing SACL control flags requires SeSecurityPrivilege.'), changed: false };
            }
            if (!args.controlFlags.includes('DACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'DACL_PRESENT is required; a null DACL is not supported.'), changed: false };
            }
            if (args.controlFlags.includes('SACL_PROTECTED') && !args.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PROTECTED requires SACL_PRESENT.'), changed: false };
            }
            if (!args.controlFlags.includes('SACL_PRESENT') && descriptor.sacl.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT cannot be removed while explicit audit ACEs remain.'), changed: false };
            }
            descriptor.controlFlags = [...args.controlFlags];
            eventType = 'directory.security-descriptor.control-flags.updated';
            eventPayload = { objectId, controlFlags: [...args.controlFlags] };
          }

          descriptor.revision += 1;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(candidate => candidate.domainControllerId === writer.dc.id)
            .map(candidate => candidate.highestCommittedUsn)) };
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          replica.highestCommittedUsn = allocator.value;
          replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            ...eventPayload,
            securityDescriptorId: descriptor.id,
            securityDescriptorRevision: descriptor.revision
          }, writer.dc.id);
          return {
            value: { ok: true, result: canReadDescriptor(current, replica, object)
              ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Security Descriptor change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.rename'
      || parsed.data.operation === 'object.move'
      || parsed.data.operation === 'object.delete'
      || parsed.data.operation === 'object.restore') {
      const mutation = parsed.data;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const expectedRevision = mutation.arguments.expectedRevision;
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[mutation.arguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const object = located.object;
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          if (object.namingContextRoot || isProtectedDirectoryObject(object) || isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The selected Directory Object is protected from this operation.'), changed: false };
          }
          const replica = located.replica;
          const subtree = collectDirectorySubtree(replica, object.id);
          const subtreeIds = new Set(subtree.map(item => item.id));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(item => item.domainControllerId === writer.dc.id)
            .map(item => item.highestCommittedUsn)) };
          const now = this.now();
          const structuralClass = getStructuralDirectoryClass(object);
          const objectClassGuid = structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;

          if (mutation.operation === 'object.rename') {
            const permissionParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deletePermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const createPermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!deletePermission.granted || !createPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Renaming requires Delete Child and Create Child permissions on the parent object.'), changed: false };
            }
            const rdnValue = mutation.arguments.rdnValue.trim();
            if (!rdnValue || hasInvalidRdnControlCharacters(rdnValue)) {
              return { value: failure('DIRECTORY_INVALID_DN', 'The new RDN contains invalid control characters.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(rdnValue)
              + (object.parentId ? ',' + replica.objects[object.parentId].distinguishedName : '');
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The new distinguished name is already in use.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            updateDirectorySubtreeDns(replica, subtree, object, parent, rdnValue, allocator, now);
          } else if (mutation.operation === 'object.move') {
            const oldParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const oldParentPermission = oldParent ? checkAccess(current, replica, oldParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const parent = replica.objects[mutation.arguments.newParentId];
            const newParentPermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!oldParentPermission.granted || !newParentPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Moving an object requires Delete Child on its current parent and Create Child on its destination.'), changed: false };
            }
            if (!parent || parent.lifecycle !== 'live' || !isDirectoryContainer(parent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination must be a live container in the same Naming Context.'), changed: false };
            }
            if (!structuralClass) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Move is not implemented for this Directory Object class.'), changed: false };
            }
            if (!DIRECTORY_CLASS_CATALOG[structuralClass].systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination is not an allowed superior for the ' + structuralClass + ' object class.'), changed: false };
            }
            if (subtreeIds.has(parent.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Directory Object cannot be moved into its own subtree.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue) + ',' + parent.distinguishedName;
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The destination already contains an object with this distinguished name.'), changed: false };
            }
            updateDirectorySubtreeDns(replica, subtree, object, parent, null, allocator, now);
          } else if (mutation.operation === 'object.delete') {
            const parent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deleteChild = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const deleteObject = checkAccess(current, replica, object, DirectoryAccessMask.Delete);
            if (!deleteChild.granted && !deleteObject.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Deleting an object requires Delete Child on its parent or Delete permission on the object.'), changed: false };
            }
            if (subtree.length > 1) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'A container with live child objects cannot be tombstoned until its children are moved or deleted.'), changed: false };
            }
            for (const [linkId, link] of Object.entries(replica.linkedValues)) {
              if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
                delete replica.linkedValues[linkId];
                allocator.value += 1;
              }
            }
            object.lifecycle = 'deleted';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          } else {
            if (object.lifecycle !== 'deleted') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Only a tombstoned Directory Object can be restored.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            const restorePermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!restorePermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Restoring an object requires Create Child permission on its original parent.'), changed: false };
            }
            if (object.parentId && (!parent || parent.lifecycle !== 'live')) {
              return { value: failure('DIRECTORY_NOT_FOUND', 'The original parent container is no longer available.'), changed: false };
            }
            if (directoryDnConflict(replica, object.distinguishedName, new Set([object.id]))) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The original distinguished name has been reused.'), changed: false };
            }
            const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, object.attributes, object.id);
            if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
            object.lifecycle = 'live';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          }
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.object.' + mutation.operation.split('.')[1], {
            objectId: object.id,
            partitionId: object.partitionId,
            distinguishedName: object.distinguishedName,
            affectedObjectIds: subtree.map(item => item.id)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'dc.dns.register') {
      const args = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current =>
          registerDirectoryDns(current, callerMachineId, runtimeId, args.domainControllerId,
            args.expectedRevision, this.now(), correlationId));
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'Directory DNS registration failed.');
      }
    }

    if (parsed.data.operation === 'dc.activate') {
      const activationArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const dc = current.runtimeState.domainControllers[activationArguments.domainControllerId];
          if (!dc) return { value: failure('DIRECTORY_DC_NOT_FOUND', 'The selected Domain Controller does not exist.'), changed: false };
          if (dc.machineId !== callerMachineId) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Only the Domain Controller Machine can activate its own NTDS Service.'), changed: false };
          const facts = current.runtimeState.machineCapabilities[callerMachineId];
          if (!facts || facts.runtimeId !== runtimeId) return { value: failure('DIRECTORY_RUNTIME_MISMATCH', 'The latest Machine Capability Snapshot belongs to another Runtime.'), changed: false };
          if (!facts.installedRoles.includes('AD-Domain-Services')) return { value: failure('DIRECTORY_ADDS_ROLE_NOT_INSTALLED', 'The Active Directory Domain Services role is no longer installed.'), changed: false };
          if (current.runtimeState.machines[callerMachineId]?.powerState !== 'running') return { value: failure('DIRECTORY_MACHINE_NOT_READY', 'The Domain Controller Machine must remain powered on during activation.'), changed: false };
          if (facts.windowsServices.NTDS !== 'running') return { value: failure('DIRECTORY_NTDS_NOT_RUNNING', 'The Runtime has not reported the NTDS Service as running.'), changed: false };
          if (dc.promotionState === 'active' && dc.ntdsServiceState === 'running') {
            return { value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          dc.promotionState = 'active';
          dc.ntdsServiceState = 'running';
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.dc.activated', {
            domainControllerId: dc.id,
            machineId: callerMachineId
          }, dc.id);
          return {
            value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Domain Controller activation could not be persisted.');
      }
    }

    try {
      const lab = await this.repository.getLab(labId);
      if (!lab.blueprint.machines[callerMachineId]) return failure('DIRECTORY_MACHINE_NOT_FOUND', 'The caller Machine does not exist in this Lab.');
      if (authContext && !isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
      }
      const request = parsed.data;
      switch (request.operation) {
        case 'forest.get': {
          const forestId = request.arguments.forestId || Object.keys(lab.runtimeState.forests)[0];
          const forest = forestId ? lab.runtimeState.forests[forestId] : undefined;
          return forest
            ? { ok: true, result: forest, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Forest was found in this Lab.');
        }
        case 'domain.get': {
          const domainId = request.arguments.domainId || Object.keys(lab.runtimeState.domains)[0];
          const domain = domainId ? lab.runtimeState.domains[domainId] : undefined;
          return domain
            ? { ok: true, result: domain, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Domain was found in this Lab.');
        }
        case 'partition.list': {
          const partitions = Object.values(lab.runtimeState.directoryPartitions)
            .filter(partition => !request.arguments.forestId || partition.forestId === request.arguments.forestId);
          return { ok: true, result: partitions, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'dc.list': {
          const domainControllers = Object.values(lab.runtimeState.domainControllers)
            .filter(dc => !request.arguments.domainId || dc.domainId === request.arguments.domainId);
          return { ok: true, result: domainControllers, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'replica.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            .map(replica => ({
              id: replica.id,
              partitionId: replica.partitionId,
              domainControllerId: replica.domainControllerId,
              mode: replica.mode,
              objectCount: Object.keys(replica.objects).length,
              revision: replica.revision,
              highestCommittedUsn: replica.highestCommittedUsn
            }));
          return { ok: true, result: replicas, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'gpo.gpt.read': {
          const args = request.arguments;
          const callerDc = Object.values(lab.runtimeState.domainControllers).find(candidate =>
            candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
          if (!callerDc) return failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy reads require an active Domain Controller Runtime.');
          const callerDomain = lab.runtimeState.domains[callerDc.domainId];
          if (!callerDomain) return failure('DIRECTORY_PARTITION_NOT_FOUND', 'The caller Domain Controller has no active Domain.');
          const reader = findDirectoryReader(lab, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!reader.ok) return { ok: false, error: reader.error };
          const gpo = reader.replica.objects[args.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist on the active Domain Controller.');
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; Group Policy protocol processing must deny this GPO.');
          }
          const visible = projectReadableObject(lab, reader.replica, gpo);
          if (!visible) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires Read access to the Group Policy Container.');
          }
          const visibleVersion = visible.attributes.versionNumber?.find(value => value.type === 'integer');
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const gpcVersion = versionAttribute?.value;
          if (!visibleVersion || typeof gpcVersion !== 'number' || !Number.isInteger(gpcVersion)
            || gpcVersion < 0 || gpcVersion > 0xffffffff || visibleVersion.value !== gpcVersion) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires permission to read the GPC versionNumber attribute.');
          }
          const sysvol = lab.runtimeState.sysvolReplicas[reader.dc.id];
          if (!sysvol) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The active Domain Controller has no SYSVOL Replica.');
          const guid = gpo.objectGuid.toUpperCase();
          const prefix = 'Policies/{' + guid + '}/';
          const gptIniPath = prefix + 'GPT.INI';
          const gptIniFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === gptIniPath.toLowerCase());
          if (gptIniFiles.length !== 1 || gptIniFiles[0].contentRef || typeof gptIniFiles[0].contentBase64 !== 'string') {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO GPT.INI file is missing, duplicated or unavailable for reading.');
          }
          const gptIniContent = decodeBase64Utf8(gptIniFiles[0].contentBase64);
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          const gptIniVersion = iniMatch ? Number(iniMatch[1]) : NaN;
          if (!Number.isSafeInteger(gptIniVersion) || gptIniVersion !== gpcVersion || gptIniFiles[0].version !== gpcVersion) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy data cannot be read safely.');
          }
          const policyPath = prefix + (args.category === 'user' ? 'User' : 'Machine') + '/Registry.pol';
          const policyFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === policyPath.toLowerCase());
          if (policyFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate Registry.pol paths with different casing.');
          }
          const policyFile = policyFiles[0];
          if (policyFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The Registry.pol content is stored in an external content reference that this Host cannot materialize.');
          }
          if (policyFile) {
            const policyBytes = typeof policyFile.contentBase64 === 'string'
              ? decodeBase64Bytes(policyFile.contentBase64) : null;
            if (!policyBytes) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol content is missing or is not canonical Base64.');
            }
            if (!isValidRegistryPolicyFile(policyBytes)) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol file does not conform to the MS-GPREG version 1 message syntax.');
            }
          }
          const policyEntries = policyFile && typeof policyFile.contentBase64 === 'string'
            ? decodeRegistryPolicyBase64(policyFile.contentBase64) : [];
          const securityTemplatePath = prefix + 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
          const securityTemplateFiles = args.category === 'computer'
            ? Object.values(sysvol.files).filter(file => file.path.toLowerCase() === securityTemplatePath.toLowerCase()) : [];
          if (securityTemplateFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate GptTmpl.inf paths with different casing.');
          }
          const securityTemplateFile = securityTemplateFiles[0];
          if (securityTemplateFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The GptTmpl.inf content is stored in an external content reference that this Host cannot materialize.');
          }
          const securityTemplateEntries = securityTemplateFile
            ? typeof securityTemplateFile.contentBase64 === 'string'
              ? decodeSecurityTemplateBase64(securityTemplateFile.contentBase64)
              : (() => { throw new Error('GptTmpl.inf content is missing or is not canonical Base64.'); })()
            : [];
          return {
            ok: true,
            result: {
              object: visible,
              domainControllerId: reader.dc.id,
              category: args.category,
              path: policyFile?.path || policyPath,
              exists: !!policyFile,
              contentBase64: policyFile?.contentBase64 ?? null,
              policyEntries,
              securityTemplatePath: securityTemplateFile?.path || securityTemplatePath,
              securityTemplateExists: !!securityTemplateFile,
              securityTemplateEntries,
              securityTemplateFileVersion: securityTemplateFile?.version ?? null,
              fileVersion: policyFile?.version ?? null,
              modifiedAt: policyFile?.modifiedAt ?? null,
              gpcVersion,
              gptIniVersion,
              gptIniPath,
              sysvolReplicaVersion: sysvol.version
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.process': {
          const args = request.arguments;
          // Reuse the authoritative target-token, scope, inheritance and ACL evaluation.
          const effective = await this.execute(labId, callerMachineId, runtimeId, 'gpo.effective', {
            targetObjectId: args.targetObjectId,
            category: args.category,
            domainControllerId: args.domainControllerId
          }, correlationId + ':effective', authContext);
          if (!effective.ok) return effective;
          const effectiveResult = effective.result as {
            targetObjectId: string;
            targetDomainControllerId: string;
            category: 'user' | 'computer';
            scopeChain: Array<{ objectId: string }>;
            appliedGpos: Array<{ gpoObject: DirectoryObjectRecord; applicationOrder: number; scopeObjectId: string; linkOrder: number; enforced: boolean }>;
            ignoredGpos: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }>;
          };
          const policySources: Array<{
            gpoObjectId: string;
            displayName: string;
            applicationOrder: number;
            enforced: boolean;
            scopeOrder: number;
            linkOrder: number;
            entries: ReturnType<typeof decodeRegistryPolicyBase64>;
            securityEntries: ReturnType<typeof decodeSecurityTemplateBase64>;
          }> = [];
          for (const applied of effectiveResult.appliedGpos) {
            const read = await this.execute(labId, callerMachineId, runtimeId, 'gpo.gpt.read', {
              gpoObjectId: applied.gpoObject.id,
              category: args.category
            }, correlationId + ':gpt:' + applied.gpoObject.id);
            if (!read.ok) return read;
            const gpt = read.result as {
              exists: boolean; contentBase64: string | null; domainControllerId: string;
              securityTemplateEntries?: ReturnType<typeof decodeSecurityTemplateBase64>;
            };
            if (gpt.domainControllerId !== effectiveResult.targetDomainControllerId) {
              return failure('DIRECTORY_REPLICA_UNAVAILABLE',
                'The GPO scope result and SYSVOL policy data were read from different Domain Controller replicas.');
            }
            const displayName = applied.gpoObject.attributes.displayName?.find(value => value.type === 'string')?.value
              || applied.gpoObject.objectGuid;
            policySources.push({
              gpoObjectId: applied.gpoObject.id,
              displayName,
              applicationOrder: applied.applicationOrder,
              enforced: applied.enforced,
              scopeOrder: effectiveResult.scopeChain.findIndex(scope => scope.objectId === applied.scopeObjectId),
              linkOrder: applied.linkOrder,
              entries: gpt.exists && gpt.contentBase64 ? decodeRegistryPolicyBase64(gpt.contentBase64) : [],
              securityEntries: gpt.securityTemplateEntries || []
            });
          }
          const merged = mergeRegistryPolicyEntries(policySources);
          const resultantSecurityTemplate = mergeSecurityTemplateEntries(policySources.map(source => ({
            gpoObjectId: source.gpoObjectId, displayName: source.displayName,
            applicationOrder: source.applicationOrder, enforced: source.enforced,
            scopeOrder: source.scopeOrder, linkOrder: source.linkOrder,
            entries: source.securityEntries
          })));
          return {
            ok: true,
            result: {
              targetObjectId: effectiveResult.targetObjectId,
              targetDomainControllerId: effectiveResult.targetDomainControllerId,
              category: effectiveResult.category,
              appliedGpos: policySources.map(({ entries, securityEntries, ...source }) => ({
                ...source,
                registryPolicyEntryCount: entries.length
              })),
              ignoredGpos: effectiveResult.ignoredGpos,
              resultantPolicy: merged.values,
              resultantSecurityTemplate,
              deletedValues: merged.deletedValues,
              unsupportedDirectives: merged.unsupportedDirectives
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.effective': {
          const target = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId
              || replica.domainControllerId === request.arguments.domainControllerId)
            .flatMap(replica => Object.values(replica.objects).map(object => ({ replica, object })))
            .find(entry => entry.object.id === request.arguments.targetObjectId);
          if (!target || target.object.lifecycle !== 'live') {
            return failure('DIRECTORY_NOT_FOUND', 'The Group Policy target object does not exist.');
          }
          const targetClasses = target.object.objectClasses.map(name => name.toLowerCase());
          const isComputer = targetClasses.includes('computer');
          const isUser = targetClasses.includes('user') && !isComputer;
          if ((request.arguments.category === 'computer' && !isComputer)
            || (request.arguments.category === 'user' && !isUser)) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The requested policy category does not match the target object class.');
          }
          if (lab.runtimeState.directoryPartitions[target.replica.partitionId]?.kind !== 'domain') {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'Group Policy scope resolution is currently supported for domain naming contexts only.');
          }
          const scopes: typeof target.object[] = [];
          const visited = new Set<string>([target.object.id]);
          let parentId = target.object.parentId;
          while (parentId) {
            if (visited.has(parentId)) return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain contains a cycle.');
            visited.add(parentId);
            const parent = target.replica.objects[parentId];
            if (!parent || parent.lifecycle !== 'live') return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain references a missing or deleted object.');
            const parentClasses = parent.objectClasses.map(name => name.toLowerCase());
            if (parentClasses.includes('domaindns') || parentClasses.includes('organizationalunit')) {
              scopes.push(parent);
            }
            parentId = parent.parentId;
            if (visited.size > 257) return failure('DIRECTORY_NOT_SUPPORTED',
              'The Group Policy target parent chain exceeds the supported depth limit.');
          }
          scopes.reverse();
          if (!scopes.some(scope => scope.objectClasses.some(name => name.toLowerCase() === 'domaindns'))) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target is not beneath a Domain scope.');
          }
          const targetDomain = Object.values(lab.runtimeState.domains)
            .find(domain => domain.namingContextPartitionId === target.replica.partitionId);
          if (!targetDomain || !target.object.objectSid) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target must have a valid domain SID and objectSid.');
          }
          // Build the target principal's security token from this DC replica,
          // never from the administrator who happens to be querying GPMC.
          const targetTokenSids = new Set<string>([
            'S-1-1-0',       // Everyone
            'S-1-5-11'       // Authenticated Users
          ]);
          targetTokenSids.add(target.object.objectSid.toUpperCase());
          if (request.arguments.category === 'user') targetTokenSids.add('S-1-5-4'); // Interactive
          const targetMemberships = listObjectMemberOfGroups(
            target.replica, target.object, targetDomain.domainSid, true);
          for (const membership of targetMemberships) {
            const groupType = groupTypeInfo(membership.group);
            if (groupType?.securityEnabled && membership.group.objectSid) {
              targetTokenSids.add(membership.group.objectSid.toUpperCase());
            }
          }
          // Primary-group membership is not represented by a member link.
          // Resolve it explicitly so computer accounts include Domain Computers
          // and users include their configured primary security group.
          const targetPrimaryGroupRid = primaryGroupIdOf(target.object);
          if (targetPrimaryGroupRid != null) {
            const primaryGroup = findPrimaryGroupByRid(
              target.replica, targetDomain.domainSid, targetPrimaryGroupRid);
            // primaryGroupID is validated on write to reference a
            // security-enabled Global Group, so its SID belongs in the token.
            if (primaryGroup?.objectSid) {
              targetTokenSids.add(primaryGroup.objectSid.toUpperCase());
            }
          }
          const targetToken = [...targetTokenSids].sort();
          const effective: Array<{
            gpoObject: DirectoryObjectRecord;
            scopeObject: DirectoryObjectRecord;
            linkOrder: number;
            linkOptions: number;
            enforced: boolean;
            precedence: number;
          }> = [];
          const ignored: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }> = [];
          for (const scope of scopes) {
            const options = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
            if (typeof options !== 'number' || !Number.isInteger(options) || options < 0 || options > 0xffffffff) {
              return failure('DIRECTORY_SCHEMA_VIOLATION',
                'A Group Policy scope has an invalid gPOptions attribute.');
            }
            if ((options & 1) !== 0) {
              const blockedLinks = effective.filter(entry => !entry.enforced);
              for (const entry of blockedLinks) {
                ignored.push({
                  gpoObjectId: entry.gpoObject.id,
                  scopeObjectId: entry.scopeObject.id,
                  reason: 'blocked-by-inheritance'
                });
              }
              for (let index = effective.length - 1; index >= 0; index -= 1) {
                if (!effective[index].enforced) effective.splice(index, 1);
              }
            }
            const links = Object.values(target.replica.linkedValues)
              .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
              .sort((a, b) => (b.order || 1) - (a.order || 1));
            for (const link of links) {
              const linkOptions = link.options || 0;
              if ((linkOptions & 1) !== 0) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'link-disabled' });
                continue;
              }
              const gpo = target.replica.objects[link.targetObjectId];
              if (!gpo || gpo.lifecycle !== 'live'
                || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'gpo-unavailable' });
                continue;
              }
              const flags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value ?? 0;
              if (typeof flags !== 'number' || !Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
                return failure('DIRECTORY_SCHEMA_VIOLATION', 'A linked GPO has an invalid flags attribute.');
              }
              const categoryDisabled = request.arguments.category === 'user'
                ? (flags & 1) !== 0 : (flags & 2) !== 0;
              if (categoryDisabled) {
                ignored.push({
                  gpoObjectId: gpo.id, scopeObjectId: scope.id,
                  reason: request.arguments.category + '-configuration-disabled'
                });
                continue;
              }
              const functionalityVersion = gpo.attributes.gPCFunctionalityVersion
                ?.find(value => value.type === 'integer')?.value;
              if (functionalityVersion !== 2) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'unsupported-gpo-functionality' });
                continue;
              }
              const descriptor = gpo.securityDescriptorId
                ? target.replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
              if (!descriptor) {
                return failure('DIRECTORY_SCHEMA_VIOLATION',
                  'A linked GPO has no Security Descriptor; security filtering cannot be evaluated safely.');
              }
              const readAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.GenericRead
              });
              if (!readAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-read' });
                continue;
              }
              const applyAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.ControlAccess,
                objectTypeGuid: 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
              });
              if (!applyAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-apply' });
                continue;
              }
              const visible = projectReadableObject(lab, target.replica, gpo);
              if (!visible) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'query-principal-cannot-read' });
                continue;
              }
              effective.push({
                gpoObject: visible,
                scopeObject: scope,
                linkOrder: link.order || 1,
                linkOptions,
                enforced: (linkOptions & 2) !== 0,
                precedence: effective.length + 1
              });
            }
          }
          return {
            ok: true,
            result: {
              targetObjectId: target.object.id,
              targetDomainControllerId: target.replica.domainControllerId,
              category: request.arguments.category,
              scopeChain: scopes.map(scope => ({
                objectId: scope.id,
                distinguishedName: scope.distinguishedName,
                objectClass: scope.objectClasses.find(name =>
                  ['domainDNS', 'organizationalUnit'].includes(name)) || 'unknown',
                gPOptions: scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0,
                blockInheritance: ((scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0) & 1) !== 0
              })),
              appliedGpos: effective.map((entry, index) => ({
                gpoObject: entry.gpoObject,
                scopeObjectId: entry.scopeObject.id,
                scopeDistinguishedName: entry.scopeObject.distinguishedName,
                linkOrder: entry.linkOrder,
                linkOptions: entry.linkOptions,
                enforced: entry.enforced,
                applicationOrder: index + 1
              })),
              ignoredGpos: ignored
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
            (!request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            && lab.runtimeState.directoryPartitions[replica.partitionId]?.kind === 'domain');
          const inventory = [];
          for (const replica of replicas) {
            const sysvol = lab.runtimeState.sysvolReplicas[replica.domainControllerId];
            const gpcs = Object.values(replica.objects).filter(object =>
              object.lifecycle === 'live' && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer'));
            for (const object of gpcs) {
              const visible = projectReadableObject(lab, replica, object);
              if (!visible) continue;
              const links = Object.values(replica.linkedValues)
                .filter(link => link.kind === 'gpo-link' && link.targetObjectId === object.id)
                .map(link => {
                  const scope = replica.objects[link.sourceObjectId];
                  const projectedScope = scope ? projectReadableObject(lab, replica, scope) : null;
                  return projectedScope ? {
                    sourceObject: projectedScope,
                    order: link.order || 1,
                    options: link.options || 0,
                    version: link.version
                  } : null;
                }).filter((link): link is NonNullable<typeof link> => link !== null)
                .sort((a, b) => a.order - b.order);
              const guid = object.objectGuid.toUpperCase();
              const prefix = 'Policies/{' + guid + '}/';
              const files = Object.values(sysvol?.files || {}).filter(file =>
                file.path.toLowerCase().startsWith(prefix.toLowerCase()))
                .map(file => ({
                  path: file.path,
                  version: file.version,
                  modifiedAt: file.modifiedAt
                })).sort((a, b) => a.path.localeCompare(b.path));
              inventory.push({
                domainControllerId: replica.domainControllerId,
                partitionId: replica.partitionId,
                object: visible,
                links,
                sysvolFiles: files,
                sysvolReplicaVersion: sysvol?.version ?? null
              });
            }
          }
          return { ok: true, result: inventory, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'security-descriptor.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          return descriptor
            ? { ok: true, result: visibleDescriptor(descriptor), directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
        }
        case 'security-descriptor.effective.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const inheritedDacl = computeInheritedAces(replica, object, 'dacl');
          if (!inheritedDacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedDacl.message);
          const inheritedSacl = canReadSacl() ? computeInheritedAces(replica, object, 'sacl') : { ok: true as const, aces: [] };
          if (!inheritedSacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedSacl.message);
          return {
            ok: true,
            result: {
              objectId,
              explicit: visibleDescriptor(descriptor),
              inherited: { dacl: inheritedDacl.aces, sacl: inheritedSacl.aces },
              effective: {
                ...visibleDescriptor(descriptor),
                dacl: [...descriptor.dacl, ...inheritedDacl.aces],
                sacl: canReadSacl() ? [...descriptor.sacl, ...inheritedSacl.aces] : []
              },
              ...(authContext ? { saclReadable: canReadSacl() } : {})
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.class.list': {
          return { ok: true, result: Object.values(DIRECTORY_CLASS_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.class.get': {
          const definition = DIRECTORY_CLASS_CATALOG[request.arguments.objectClass];
          return {
            ok: true,
            result: { ...definition, attributes: definition.mayContain.map(name => DIRECTORY_ATTRIBUTE_CATALOG[name]) },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.attribute.list': {
          return { ok: true, result: Object.values(DIRECTORY_ATTRIBUTE_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.attribute.get': {
          const definition = DIRECTORY_ATTRIBUTE_CATALOG[request.arguments.attribute];
          return definition
            ? { ok: true, result: definition, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested Schema Attribute was not found.');
        }
        case 'group.members.list': {
          const groupId = request.arguments.groupId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[groupId]);
          const group = replica?.objects[groupId];
          if (!replica || !group || group.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Group does not exist.');
          if (!group.objectClasses.includes('group')) return failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected Directory Object is not a Group.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Group membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, group, 'member')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading Group membership requires Read Property on member.');
          const members = listGroupMembers(replica, group, domain.domainSid, request.arguments.recursive);
          const visibleMembers: GroupMemberProjection[] = [];
          for (const member of members) {
            const projected = projectReadableObject(lab, replica, member.object);
            const pathsReadable = member.viaGroupIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'member');
            });
            if (!projected || !pathsReadable || (member.membershipTypes.includes('primary-group')
              && !canReadAttribute(lab, replica, member.object, 'primaryGroupID'))) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleMembers.push({ ...member, object: projected });
          }
          return { ok: true, result: { groupId, recursive: request.arguments.recursive, members: visibleMembers }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.memberof.list': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, object, 'memberof')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading reverse membership requires Read Property on memberOf.');
          const groups = listObjectMemberOfGroups(replica, object, domain.domainSid, request.arguments.recursive);
          const visibleGroups: MemberOfProjection[] = [];
          for (const membership of groups) {
            const projected = projectReadableObject(lab, replica, membership.group);
            const pathsReadable = membership.viaObjectIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'memberof')
                && (!membership.membershipTypes.includes('primary-group') || !isUserOrComputer(source)
                  || canReadAttribute(lab, replica, source, 'primaryGroupID'));
            });
            if (!projected || !pathsReadable || !canReadMembership(lab, replica, membership.group, 'member')) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleGroups.push({ ...membership, group: projected });
          }
          return { ok: true, result: { objectId, recursive: request.arguments.recursive, groups: visibleGroups }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.get': {
          const lookup = request.arguments;
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !lookup.partitionId || replica.partitionId === lookup.partitionId);
          const matches = replicas.flatMap(replica => Object.values(replica.objects)
            .filter(object => {
              if (lookup.objectId) return object.id === lookup.objectId;
              if (lookup.objectGuid) return object.objectGuid.toLowerCase() === lookup.objectGuid.toLowerCase();
              if (lookup.objectSid) return object.objectSid?.toLowerCase() === lookup.objectSid.toLowerCase();
              return object.distinguishedName.toLowerCase() === lookup.distinguishedName?.toLowerCase();
            })
            .map(object => projectReadableObject(lab, replica, object))
            .filter((object): object is DirectoryObjectRecord => object !== null));
          if (!matches.length) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.');
          if (matches.length > 1) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object identifier is ambiguous across Naming Contexts.');
          return { ok: true, result: matches[0], directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.search': {
          const search = request.arguments;
          if (search.filter) {
            const unsupportedAttribute = (() => {
              const visit = (filter: any): string | null => {
                if (filter.op === 'and' || filter.op === 'or') {
                  for (const child of filter.filters) { const result = visit(child); if (result) return result; }
                  return null;
                }
                if (filter.op === 'not') return visit(filter.filter);
                const attribute = String(filter.attribute || '').toLowerCase();
                return DIRECTORY_FILTER_ATTRIBUTES.has(attribute) ? null : attribute;
              };
              return visit(search.filter);
            })();
            if (unsupportedAttribute) return failure('DIRECTORY_FILTER_INVALID', 'The filter uses an attribute that is not supported by the Directory Schema Catalog.', { attribute: unsupportedAttribute });
          }
          const filterAttributes = search.filter ? directoryFilterAttributeNames(search.filter) : [];
          if (authContext && filterAttributes.some(name => !DIRECTORY_IDENTITY_READ_FIELDS.has(name)
            && !(name in DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)
            && !Object.values(DIRECTORY_ATTRIBUTE_CATALOG).some(attribute => attribute.ldapDisplayName.toLowerCase() === name))) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated search supports identity fields, linked membership attributes and cataloged attributes only.');
          }
          const canReadFilterAttribute = (replica: DirectoryReplicaState, object: DirectoryObjectRecord, name: string): boolean => {
            if (name === 'member' || name === 'memberof') return canReadMembership(lab, replica, object, name);
            return canReadAttribute(lab, replica, object, name);
          };
          const candidates = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !search.partitionId || replica.partitionId === search.partitionId)
            .flatMap(replica => Object.values(replica.objects)
              .filter(object => object.lifecycle === 'live' && objectMatchesSearchScope(object, search.baseDn, search.scope))
              // Check all filter leaves before evaluating the expression, including
              // negation and disjunction, so hidden attributes are not searchable.
              .filter(object => filterAttributes.every(name => canReadFilterAttribute(replica, object, name)))
              .map(object => projectSearchObject(lab, replica, object,
                filterAttributes.filter(name => name === 'member' || name === 'memberof')))
              .filter((object): object is DirectoryObjectRecord => object !== null))
            .filter(object => !search.filter || matchesDirectoryFilter(object, search.filter))
            .sort((left, right) => left.distinguishedName.localeCompare(right.distinguishedName));
          const total = candidates.length;
          const objects = candidates.slice(search.offset, search.offset + search.pageSize);
          const nextOffset = search.offset + objects.length < total ? search.offset + objects.length : null;
          return {
            ok: true,
            result: { objects, total, offset: search.offset, pageSize: search.pageSize, nextOffset },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
      }
    } catch (cause) {
      return failure('DIRECTORY_NOT_FOUND', cause instanceof Error ? cause.message : 'The Lab could not be read.');
    }

    return failure('DIRECTORY_NOT_SUPPORTED', 'The requested Directory Engine operation is not implemented in this phase.', { operation });
  }
}).toLowerCase());
  if (conflictingAccount) {
    return failure('DIRECTORY_DC_ACCOUNT_MISMATCH', 'Another live Computer account already uses this machine SAM account name.');
  }

  return {
    ok: true,
    result: {
      mode: 'promote-additional-dc',
      forest,
      domain,
      sourceDomainController: {
        id: sourceDc.id, machineId: sourceDc.machineId,
        siteId: sourceDc.siteId, isGlobalCatalog: sourceDc.isGlobalCatalog
      },
      targetMachine: {
        machineId: targetMachineId, computerName, fqdn,
        addresses: targetAddresses, selectedDnsServer
      },
      computerAccount: {
        objectId: account.id, objectSid: account.objectSid,
        distinguishedName: account.distinguishedName,
        userAccountControl: accountUac, machineTrustGeneration: membership.machineTrustRef.generation
      },
      site: { id: site.id, name: site.rdnValue },
      replicationPlan
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

function createForest(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  request: Extract<DirectoryEngineRequest, { operation: 'forest.bootstrap' }>['arguments'],
  dsrmSecretRef: SecretRef,
  now: number,
  correlationId: string
): DirectoryEngineResult<unknown> {
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { ok: false, error: preflight };
  if (Object.keys(lab.runtimeState.forests).length || Object.keys(lab.runtimeState.domains).length || Object.keys(lab.runtimeState.domainControllers).length) {
    return failure('DIRECTORY_FOREST_EXISTS', 'This Lab already contains Forest or Domain Controller state. Multi-Forest bootstrap is not implemented in Directory Engine v1.');
  }

  const domainDnsName = normalizeDomainDnsName(request.domainDnsName);
  if (!domainDnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
  const netbiosName = normalizeNetbiosName(request.netbiosName);
  if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');

  const labels = domainDnsName.split('.');
  const domainDn = labels.map(label => 'DC=' + label).join(',');
  const configurationDn = 'CN=Configuration,' + domainDn;
  const schemaDn = 'CN=Schema,' + configurationDn;
  const forestId = makeId('forest');
  const domainId = makeId('domain');
  const schemaPartitionId = makeId('partition-schema');
  const configurationPartitionId = makeId('partition-configuration');
  const domainPartitionId = makeId('partition-domain');
  const domainControllerId = 'dc-' + callerMachineId;
  const invocationId = crypto.randomUUID();
  const domainSid = createDomainSid();
  const usnAllocator = { value: 0 };
  const functionalLevel = (request.functionalLevel || 'WindowsServer2025') as ForestState['functionalLevel'];

  const schemaReplica = createReplica(makeId('directory-replica'), schemaPartitionId, domainControllerId, invocationId);
  const configurationReplica = createReplica(makeId('directory-replica'), configurationPartitionId, domainControllerId, invocationId);
  const domainReplica = createReplica(makeId('directory-replica'), domainPartitionId, domainControllerId, invocationId);

  const schemaRoot = addObject(schemaReplica, schemaPartitionId, domainSid, now, usnAllocator, ['top', 'dMD'], 'CN', 'Schema', null, {
    name: stringValue('Schema')
  }, { rootDn: schemaDn });
  const configurationRoot = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'configuration'], 'CN', 'Configuration', null, {
    name: stringValue('Configuration')
  }, { rootDn: configurationDn });
  const domainRoot = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'domainDNS'], 'DC', labels[0], null, {
    dc: labels.map(label => ({ type: 'string' as const, value: label })),
    nETBIOSName: stringValue(netbiosName),
    name: stringValue(domainDnsName)
  }, { rootDn: domainDn, objectSid: domainSid });

  const schemaPartition: DirectoryPartitionState = {
    id: schemaPartitionId, forestId, kind: 'schema', namingContextDn: schemaDn, rootObjectId: schemaRoot.id
  };
  const configurationPartition: DirectoryPartitionState = {
    id: configurationPartitionId, forestId, kind: 'configuration', namingContextDn: configurationDn, rootObjectId: configurationRoot.id
  };
  const domainPartition: DirectoryPartitionState = {
    id: domainPartitionId, forestId, kind: 'domain', namingContextDn: domainDn, rootObjectId: domainRoot.id, domainId
  };

  const sites = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Sites', configurationRoot, {});
  const site = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'site'], 'CN', 'Default-First-Site-Name', sites, {
    name: stringValue('Default-First-Site-Name')
  });
  const servers = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Servers', site, {});
  const machineName = lab.blueprint.machines[callerMachineId].displayName.toUpperCase();
  const server = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'server'], 'CN', machineName, servers, {
    name: stringValue(machineName)
  });
  const ntdsSettings = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'nTDSDSA'], 'CN', 'NTDS Settings', server, {
    options: integerValue(0)
  });

  const users = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Users', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Computers', domainRoot, {});
  const domainControllersOu = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'organizationalUnit'], 'OU', 'Domain Controllers', domainRoot, {
    ou: stringValue('Domain Controllers')
  });
  const builtin = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'builtinDomain'], 'CN', 'Builtin', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'ForeignSecurityPrincipals', domainRoot, {});
  const system = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'System', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Managed Service Accounts', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Keys', domainRoot, {});

  const domainAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Admins', 512, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Users', 513, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Guests', 514, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Computers', 515, 'global');
  const domainControllers = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Controllers', 516, 'global');
  const schemaAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Schema Admins', 518, 'universal');
  const enterpriseAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Enterprise Admins', 519, 'universal');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Group Policy Creator Owners', 520, 'global');

  const builtinAdministrators = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Administrators', builtin, {
    sAMAccountName: stringValue('Administrators'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-544' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Users', builtin, {
    sAMAccountName: stringValue('Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-545' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Guests', builtin, {
    sAMAccountName: stringValue('Guests'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-546' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Remote Desktop Users', builtin, {
    sAMAccountName: stringValue('Remote Desktop Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-555' });

  const administrator = addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Administrator', 500, 512, 513);
  // The built-in domain Administrator supports both down-level and UPN logon names.
  administrator.attributes.userPrincipalName = stringValue('Administrator@' + domainDnsName);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Guest', 501, 514, 514);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'krbtgt', 502, 514, 513);

  const computer = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user', 'computer'], 'CN', machineName, domainControllersOu, {
    sAMAccountName: stringValue(machineName + '$'),
    dNSHostName: stringValue(machineName.toLowerCase() + '.' + domainDnsName),
    userAccountControl: integerValue(8192),
    primaryGroupID: integerValue(516),
    servicePrincipalName: [
      { type: 'string', value: 'HOST/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'LDAP/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'GC/' + machineName.toLowerCase() + '.' + domainDnsName }
    ]
  }, { objectSid: domainSid + '-1000' });

  server.attributes.serverReference = stringValue(computer.distinguishedName);

  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, enterpriseAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, schemaAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, domainAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, enterpriseAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllers.id, computer.id, 'member');

  const policies = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Policies', system, {});
  const defaultDomainPolicyGuid = '31b2f340-016d-11d2-945f-00c04fb984f9';
  const defaultDcPolicyGuid = '6ac1786c-016f-11d2-945f-00c04fb984f9';
  const domainPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDomainPolicyGuid.toUpperCase() + '}';
  const dcPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDcPolicyGuid.toUpperCase() + '}';
  const defaultDomainPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDomainPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Policy'),
    gPCFileSysPath: stringValue(domainPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDomainPolicyGuid });
  const defaultDcPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDcPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Controllers Policy'),
    gPCFileSysPath: stringValue(dcPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDcPolicyGuid });
  addDefaultGpoApplyAce(domainReplica, defaultDomainPolicy);
  addDefaultGpoApplyAce(domainReplica, defaultDcPolicy);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainRoot.id, defaultDomainPolicy.id, 'gpo-link', { order: 1, flags: 0 });
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllersOu.id, defaultDcPolicy.id, 'gpo-link', { order: 1, flags: 0 });

  const replicas: DirectoryReplicaState[] = [schemaReplica, configurationReplica, domainReplica];
  for (const replica of replicas) {
    replica.highestCommittedUsn = usnAllocator.value;
    replica.upToDatenessVector[invocationId] = usnAllocator.value;
  }

  const forest: ForestState = {
    id: forestId,
    rootDomainId: domainId,
    schemaPartitionId,
    configurationPartitionId,
    functionalLevel
  };
  const domain: DomainState = {
    id: domainId,
    forestId,
    namingContextPartitionId: domainPartitionId,
    rootObjectId: domainRoot.id,
    domainSid,
    domainGuid: domainRoot.objectGuid,
    dnsName: domainDnsName,
    netbiosName,
    ridAllocation: {
      nextRid: 1001,
      poolStart: 1000,
      poolEnd: 2000,
      ridMasterDcId: domainControllerId
    },
    functionalLevel: functionalLevel as DomainState['functionalLevel']
  };
  const domainController: DomainControllerState = {
    id: domainControllerId,
    machineId: callerMachineId,
    domainId,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    dsrmSecretRef,
    siteId: site.id,
    isGlobalCatalog: true,
    promotionState: 'provisioning',
    ntdsServiceState: 'stopped'
  };
  const sysvol: SysvolReplicaState = {
    domainControllerId,
    files: {
      ['Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      },
      ['Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      }
    },
    version: 0
  };

  lab.runtimeState.forests[forestId] = forest;
  lab.runtimeState.domains[domainId] = domain;
  lab.runtimeState.directoryPartitions[schemaPartitionId] = schemaPartition;
  lab.runtimeState.directoryPartitions[configurationPartitionId] = configurationPartition;
  lab.runtimeState.directoryPartitions[domainPartitionId] = domainPartition;
  lab.runtimeState.directoryReplicas[schemaReplica.id] = schemaReplica;
  lab.runtimeState.directoryReplicas[configurationReplica.id] = configurationReplica;
  lab.runtimeState.directoryReplicas[domainReplica.id] = domainReplica;
  lab.runtimeState.domainControllers[domainControllerId] = domainController;
  lab.runtimeState.sysvolReplicas[domainControllerId] = sysvol;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;

  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.forest.created', {
    forestId,
    domainId,
    domainDnsName,
    netbiosName,
    partitionCount: 3
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.domain.created', {
    domainId,
    namingContextPartitionId: domainPartitionId
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dc.provisioning', {
    domainControllerId,
    machineId: callerMachineId,
    ntdsServiceState: 'stopped'
  }, domainControllerId);

  return {
    ok: true,
    result: {
      forest,
      domain,
      domainController,
      partitions: [schemaPartition, configurationPartition, domainPartition],
      defaultObjectsCreated: Object.keys(schemaReplica.objects).length
        + Object.keys(configurationReplica.objects).length
        + Object.keys(domainReplica.objects).length
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

const DIRECTORY_FILTER_ATTRIBUTES = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

function directoryObjectAttributeValues(object: DirectoryObjectRecord, attribute: string): DirectoryAttributeValue[] {
  const key = attribute.toLowerCase();
  if (key === 'objectguid') return [{ type: 'guid', value: object.objectGuid }];
  if (key === 'objectsid') return object.objectSid ? [{ type: 'sid', value: object.objectSid }] : [];
  if (key === 'objectclass') return object.objectClasses.map(value => ({ type: 'string', value }));
  if (key === 'objectcategory') {
    const structural = getStructuralDirectoryClass(object);
    const category = structural === 'user' ? 'Person'
      : structural === 'computer' ? 'Computer'
      : structural === 'group' ? 'Group'
      : structural === 'organizationalUnit' ? 'Organizational-Unit'
      : structural === 'container' ? 'Container'
      : object.objectClasses.includes('domainDNS') ? 'Domain-DNS' : null;
    if (!category) return [];
    const marker = object.distinguishedName.search(/,DC=/i);
    const domainDn = marker >= 0 ? object.distinguishedName.slice(marker + 1)
      : /^DC=/i.test(object.distinguishedName) ? object.distinguishedName : '';
    if (!domainDn) return [];
    return [{ type: 'string', value: 'CN=' + category + ',CN=Schema,CN=Configuration,' + domainDn }];
  }
  if (key === 'distinguishedname') return [{ type: 'dn', value: object.distinguishedName }];
  if (key === 'cn' && object.rdnAttribute.toLowerCase() === 'cn') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'ou' && object.rdnAttribute.toLowerCase() === 'ou') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'dc' && object.rdnAttribute.toLowerCase() === 'dc') {
    const values = object.attributes.dc;
    return values || [{ type: 'string', value: object.rdnValue }];
  }
  const name = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
  return name ? object.attributes[name] : [];
}

function directoryAttributeValueEquals(left: DirectoryAttributeValue, right: DirectoryAttributeValue): boolean {
  if (left.type !== right.type) return false;
  if (left.type === 'string' && right.type === 'string') return left.value.toLowerCase() === right.value.toLowerCase();
  if (left.type === 'dn' && right.type === 'dn') return left.value.toLowerCase() === right.value.toLowerCase();
  return left.value === right.value;
}

function matchesDirectoryFilter(object: DirectoryObjectRecord, filter: {
  op: 'and' | 'or' | 'not' | 'eq' | 'present' | 'prefix' | 'substring';
  filters?: any[];
  filter?: any;
  attribute?: string;
  value?: any;
  initial?: string;
  any?: string[];
  final?: string;
}): boolean {
  if (filter.op === 'and') return (filter.filters || []).every(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'or') return (filter.filters || []).some(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'not') return !matchesDirectoryFilter(object, filter.filter);
  const values = directoryObjectAttributeValues(object, filter.attribute || '');
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') {
    if ((filter.attribute || '').toLowerCase() === 'objectcategory' && filter.value?.type === 'string') {
      const expected = filter.value.value.toLowerCase();
      return values.some(value => {
        if (value.type !== 'string') return false;
        const actual = value.value.toLowerCase();
        return expected.includes(',') ? actual === expected : actual.startsWith('cn=' + expected + ',');
      });
    }
    return values.some(value => directoryAttributeValueEquals(value, filter.value));
  }
  if (filter.op === 'prefix') {
    return values.some(value => value.type === 'string' && value.value.toLowerCase().startsWith(String(filter.value || '').toLowerCase()));
  }
  if (filter.op === 'substring') {
    const initial = filter.initial?.toLowerCase();
    const final = filter.final?.toLowerCase();
    const any = (filter.any || []).map(part => part.toLowerCase());
    return values.some(value => {
      if (value.type !== 'string') return false;
      const candidate = value.value.toLowerCase();
      if (initial !== undefined && !candidate.startsWith(initial)) return false;
      if (final !== undefined && !candidate.endsWith(final)) return false;
      let cursor = initial?.length || 0;
      for (const part of any) {
        const found = candidate.indexOf(part, cursor);
        if (found < 0) return false;
        cursor = found + part.length;
      }
      return cursor <= candidate.length - (final?.length || 0);
    });
  }
  return false;
}

function parentDistinguishedName(dn: string): string | null {
  let escaped = false;
  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index];
    if (escaped) { escaped = false; continue; }
    if (character === '\\') { escaped = true; continue; }
    if (character === ',') return dn.slice(index + 1);
  }
  return null;
}

function isWithinDistinguishedName(dn: string, baseDn: string): boolean {
  const candidate = dn.toLowerCase();
  const base = baseDn.toLowerCase();
  return candidate === base || candidate.endsWith(',' + base);
}

function objectMatchesSearchScope(object: DirectoryObjectRecord, baseDn: string | undefined, scope: 'base' | 'one-level' | 'subtree'): boolean {
  if (!baseDn) return true;
  if (scope === 'base') return object.distinguishedName.toLowerCase() === baseDn.toLowerCase();
  if (scope === 'one-level') return parentDistinguishedName(object.distinguishedName)?.toLowerCase() === baseDn.toLowerCase();
  return isWithinDistinguishedName(object.distinguishedName, baseDn);
}

function getDirectoryObjectClassGuidPath(objectClasses: string[]): string[] {
  return objectClasses
    .map(name => DIRECTORY_SCHEMA_CLASS_GUIDS[name.toLowerCase()])
    .filter((guid): guid is string => !!guid);
}

function getDirectoryObjectClassGuids(object: DirectoryObjectRecord): Set<string> {
  return new Set(getDirectoryObjectClassGuidPath(object.objectClasses).map(guid => guid.toLowerCase()));
}

function getDirectoryAttributeObjectTypePath(object: DirectoryObjectRecord, attributeName: string): string[] {
  const catalogEntry = Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .find(attribute => attribute.ldapDisplayName.toLowerCase() === attributeName.toLowerCase());
  if (!catalogEntry) return [];
  const structuralClass = getStructuralDirectoryClass(object);
  const classGuid = object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
    ? 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
    : structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;
  return [classGuid, catalogEntry.attributeSecurityGuid, catalogEntry.schemaIdGuid]
    .filter((guid): guid is string => !!guid);
}

// Identity metadata is a separate, minimal projection in the simulator.
// Only cataloged attributes are exposed through the authenticated attribute bag.
const DIRECTORY_IDENTITY_READ_FIELDS = new Set([
  'name', 'cn', 'ou', 'dc', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid'
]);


function directoryFilterAttributeNames(filter: Parameters<typeof matchesDirectoryFilter>[1]): string[] {
  if (filter.op === 'and' || filter.op === 'or') return (filter.filters || []).flatMap(directoryFilterAttributeNames);
  if (filter.op === 'not') return filter.filter ? directoryFilterAttributeNames(filter.filter) : [];
  return [String(filter.attribute || '').toLowerCase()];
}

function validateDirectoryClassAttributeChanges(
  objectClass: DirectoryObjectClassName,
  changes: Record<string, DirectoryAttributeValue[]>,
  existingAttributes?: Record<string, DirectoryAttributeValue[]>
): { ok: true } | { ok: false; message: string } {
  const definition = DIRECTORY_CLASS_CATALOG[objectClass];
  const allowed = new Set(definition.mayContain.map(name => name.toLowerCase()));
  for (const name of Object.keys(changes)) {
    if (!allowed.has(name.toLowerCase())) {
      return { ok: false, message: 'The attribute ' + name + ' is not permitted on the ' + objectClass + ' object class.' };
    }
  }
  for (const required of definition.mustContain) {
    const changedName = Object.keys(changes).find(name => name.toLowerCase() === required.toLowerCase());
    const existingName = Object.keys(existingAttributes || {}).find(name => name.toLowerCase() === required.toLowerCase());
    const values = changedName ? changes[changedName] : existingName ? existingAttributes?.[existingName] : undefined;
    if (!values?.length) {
      return { ok: false, message: 'The required attribute ' + required + ' must be present on the ' + objectClass + ' object class.' };
    }
  }
  return { ok: true };
}

function getStructuralDirectoryClass(object: DirectoryObjectRecord): DirectoryObjectClassName | null {
  if (object.objectClasses.includes('computer')) return 'computer';
  if (object.objectClasses.includes('group')) return 'group';
  if (object.objectClasses.includes('user')) return 'user';
  if (object.objectClasses.includes('organizationalUnit')) return 'organizationalUnit';
  if (object.objectClasses.includes('container')) return 'container';
  return null;
}

function normalizeWritableAttributes(input: Record<string, DirectoryAttributeValue[]>): {
  ok: true;
  attributes: Record<string, DirectoryAttributeValue[]>;
} | { ok: false; message: string } {
  const attributes: Record<string, DirectoryAttributeValue[]> = {};
  const canonicalNames = new Map(Object.values(DIRECTORY_ATTRIBUTE_CATALOG).map(definition => [definition.ldapDisplayName.toLowerCase(), definition.ldapDisplayName]));
  for (const [providedName, values] of Object.entries(input)) {
    const name = canonicalNames.get(providedName.toLowerCase());
    if (!name) return { ok: false, message: 'The attribute ' + providedName + ' is unknown, linked, or system-managed.' };
    const definition = DIRECTORY_ATTRIBUTE_CATALOG[name];
    if (!Array.isArray(values)) return { ok: false, message: 'The attribute ' + name + ' must be represented as a value array.' };
    if (definition.systemOnly) return { ok: false, message: 'The attribute ' + name + ' is system-managed.' };
    if (definition.singleValued && values.length > 1) return { ok: false, message: 'The attribute ' + name + ' is single-valued.' };
    if (values.some(value => value.type !== definition.attributeSyntax)) return { ok: false, message: 'The attribute ' + name + ' has an invalid value syntax.' };
    if (definition.maxLength && values.some(value => value.type === 'string' && value.value.length > definition.maxLength!)) {
      return { ok: false, message: 'The attribute ' + name + ' exceeds its maximum length.' };
    }
    if (name === 'sAMAccountName' && values.some(value => value.type === 'string'
      && (value.value.length < 1 || value.value.length > 20
        || ['"', '/', String.fromCharCode(92), '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>'].some(character => value.value.includes(character))
        || value.value.endsWith('.')))) {
      return { ok: false, message: 'The sAMAccountName contains unsupported characters or is too long.' };
    }
    if (name === 'userPrincipalName' && values.some(value => value.type === 'string'
      && (!value.value.includes('@') || value.value.startsWith('@') || value.value.endsWith('@')))) {
      return { ok: false, message: 'The userPrincipalName must contain a valid account and suffix.' };
    }
    if (name === 'dNSHostName' && values.some(value => value.type === 'string' && !normalizeDomainDnsName(value.value))) {
      return { ok: false, message: 'The dNSHostName must be a valid fully-qualified DNS name.' };
    }
    if (name === 'userAccountControl' && values.some(value => value.type === 'integer' && (value.value < 0 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The userAccountControl value is outside the supported range.' };
    }
    if (name === 'primaryGroupID' && values.some(value => value.type === 'integer' && (value.value < 1 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The primaryGroupID value is outside the supported range.' };
    }
    if (name === 'groupType' && values.some(value => value.type === 'integer' && (value.value < -0x80000000 || value.value > 0x7fffffff))) {
      return { ok: false, message: 'The groupType value is outside the signed 32-bit range.' };
    }
    attributes[name] = structuredClone(values);
  }
  return { ok: true, attributes };
}

function findDirectoryWriter(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Directory writes require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Directory writes are currently restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected writable Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica || replica.mode !== 'writable') {
    return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no writable Replica for this Naming Context.' } };
  }
  return { ok: true, domain, dc, replica };
}

function findDirectoryReader(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'GPO reads require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'GPO reads are restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica) return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no Replica for this Naming Context.' } };
  return { ok: true, domain, dc, replica };
}

function validateUniqueDirectoryAttributes(
  lab: LabRecord,
  partitionId: string,
  attributes: Record<string, DirectoryAttributeValue[]>,
  exceptObjectId?: string
): DirectoryEngineError | null {
  const sam = attributes.sAMAccountName?.find(value => value.type === 'string');
  if (sam && Object.values(lab.runtimeState.directoryReplicas).some(replica => replica.partitionId === partitionId
    && Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value.toLowerCase() === sam.value.toLowerCase())))) {
    return { code: 'DIRECTORY_SAM_EXISTS', message: 'The sAMAccountName is already in use in this Domain.' };
  }
  const upn = attributes.userPrincipalName?.find(value => value.type === 'string');
  if (upn && Object.values(lab.runtimeState.directoryReplicas).some(replica =>
    Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.userPrincipalName?.some(value => value.type === 'string' && value.value.toLowerCase() === upn.value.toLowerCase())))) {
    return { code: 'DIRECTORY_UPN_EXISTS', message: 'The userPrincipalName is already in use in this Forest.' };
  }
  return null;
}

function collectDirectorySubtree(replica: DirectoryReplicaState, rootId: string): DirectoryObjectRecord[] {
  const result: DirectoryObjectRecord[] = [];
  const queue = [rootId];
  const seen = new Set<string>();
  while (queue.length) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const object = replica.objects[id];
    if (!object) continue;
    result.push(object);
    for (const child of Object.values(replica.objects)) {
      if (child.lifecycle === 'live' && child.parentId === id) queue.push(child.id);
    }
  }
  return result;
}

function directoryDnConflict(
  replica: DirectoryReplicaState,
  distinguishedName: string,
  excludedIds: Set<string>
): boolean {
  const canonical = distinguishedName.toLowerCase();
  return Object.values(replica.objects).some(object =>
    object.lifecycle === 'live' && !excludedIds.has(object.id)
    && object.distinguishedName.toLowerCase() === canonical
  );
}

function isDirectoryContainer(object: DirectoryObjectRecord): boolean {
  return ['domainDNS', 'organizationalUnit', 'container', 'builtinDomain'].some(name => object.objectClasses.includes(name));
}

function isProtectedDirectoryObject(object: DirectoryObjectRecord): boolean {
  if (object.namingContextRoot || object.objectClasses.includes('domainDNS')) return true;
  if (object.objectSid && /-(500|502)$/.test(object.objectSid)) return true;
  return ['Domain Admins', 'Domain Controllers', 'Enterprise Admins', 'Schema Admins', 'Administrators']
    .some(name => object.rdnValue.toLowerCase() === name.toLowerCase());
}

type SecurityDescriptorSection = 'dacl' | 'sacl';
type InheritedAceView = AccessControlEntry & {
  inheritedFromObjectId: string;
  inheritedFromDistinguishedName: string;
};

function computeInheritedAces(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  section: SecurityDescriptorSection
): { ok: true; aces: InheritedAceView[] } | { ok: false; message: string } {
  const descriptorId = object.securityDescriptorId;
  const targetDescriptor = descriptorId ? replica.securityDescriptors[descriptorId] : undefined;
  if (!targetDescriptor) return { ok: false, message: 'The target Directory Object has no Security Descriptor.' };
  const protectedFlag = section === 'dacl' ? 'DACL_PROTECTED' : 'SACL_PROTECTED';
  if (targetDescriptor.controlFlags.includes(protectedFlag)) return { ok: true, aces: [] };

  const ancestors: DirectoryObjectRecord[] = [];
  const visited = new Set<string>();
  let parentId = object.parentId;
  while (parentId) {
    if (visited.has(parentId)) return { ok: false, message: 'The Directory parent chain contains a cycle.' };
    visited.add(parentId);
    const parent = replica.objects[parentId];
    if (!parent) return { ok: false, message: 'The Directory parent chain references a missing object.' };
    ancestors.push(parent);
    if (ancestors.length > 256) return { ok: false, message: 'The Directory parent chain exceeds the inheritance depth limit.' };
    parentId = parent.parentId;
  }
  ancestors.reverse();

  const targetIsContainer = isDirectoryContainer(object);
  const targetClassGuids = getDirectoryObjectClassGuids(object);
  const inherited: InheritedAceView[] = [];
  // Windows places ACEs inherited from the direct parent before ACEs inherited
  // from the grandparent and more distant ancestors.
  for (let ancestorIndex = ancestors.length - 1; ancestorIndex >= 0; ancestorIndex -= 1) {
    const ancestor = ancestors[ancestorIndex];
    const ancestorDescriptor = ancestor.securityDescriptorId
      ? replica.securityDescriptors[ancestor.securityDescriptorId]
      : undefined;
    if (!ancestorDescriptor) return { ok: false, message: 'An ancestor Directory Object has no Security Descriptor.' };

    const blockedByProtectedIntermediate = ancestors.slice(ancestorIndex + 1).some(intermediate => {
      const descriptor = intermediate.securityDescriptorId
        ? replica.securityDescriptors[intermediate.securityDescriptorId]
        : undefined;
      return descriptor?.controlFlags.includes(protectedFlag) || false;
    });
    if (blockedByProtectedIntermediate) continue;

    const distance = ancestors.length - ancestorIndex;
    for (const ace of ancestorDescriptor[section]) {
      if (ace.inherited || ace.inheritanceFlags.length === 0) continue;
      if (ace.inheritedObjectTypeGuid
        && !targetClassGuids.has(ace.inheritedObjectTypeGuid.replace(/[{}]/g, '').toLowerCase())) continue;

      const noPropagate = ace.propagationFlags.includes('no-propagate');
      if (noPropagate && distance > 1) continue;
      const containerInherit = ace.inheritanceFlags.includes('container-inherit');
      const objectInherit = ace.inheritanceFlags.includes('object-inherit');
      const appliesToTarget = targetIsContainer ? containerInherit : objectInherit;
      const propagatesThroughTarget = targetIsContainer && (containerInherit || objectInherit) && !noPropagate;
      if (!appliesToTarget && !propagatesThroughTarget) continue;

      let propagationFlags = ace.propagationFlags.filter(flag => flag !== 'no-propagate');
      if (targetIsContainer && !containerInherit && objectInherit) {
        if (!propagationFlags.includes('inherit-only')) propagationFlags.push('inherit-only');
      } else {
        propagationFlags = propagationFlags.filter(flag => flag !== 'inherit-only');
      }
      let inheritanceFlags = [...ace.inheritanceFlags];
      if (noPropagate || !targetIsContainer) {
        inheritanceFlags = [];
        propagationFlags = [];
      }

      const creatorSid = ace.trusteeSid.toUpperCase();
      const inheritedTrusteeSid = creatorSid === 'S-1-3-0'
        ? targetDescriptor.ownerSid || ace.trusteeSid
        : creatorSid === 'S-1-3-1'
          ? targetDescriptor.groupSid || ace.trusteeSid
          : ace.trusteeSid;
      inherited.push({
        ...ace,
        trusteeSid: inheritedTrusteeSid,
        inheritanceFlags,
        propagationFlags,
        inherited: true,
        inheritedFromObjectId: ancestor.id,
        inheritedFromDistinguishedName: ancestor.distinguishedName
      });
    }
  }
  return { ok: true, aces: inherited };
}

// Use the same effective DACL for directory and credential operations.
export function checkDirectoryObjectAccess(
  replica: DirectoryReplicaState, object: DirectoryObjectRecord, context: Pick<DirectoryAuthContext, 'principalSid' | 'tokenSids'>,
  requestedAccessMask: number, objectTypeGuid?: string, objectTypePath?: string[]
): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } {
  const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
  if (!descriptor) return { granted: false };
  const inherited = computeInheritedAces(replica, object, 'dacl');
  if (!inherited.ok) return { granted: false };
  const result = evaluateDirectoryAccess({
    descriptor, object, principalSid: context.principalSid, tokenSids: context.tokenSids,
    requestedAccessMask, objectTypeGuid, objectTypePath, inheritedAces: inherited.aces
  });
  return { granted: result.granted, result };
}

function hasInvalidRdnControlCharacters(value: string): boolean {
  return Array.from(value).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127);
}

function updateDirectorySubtreeDns(
  replica: DirectoryReplicaState,
  subtree: DirectoryObjectRecord[],
  root: DirectoryObjectRecord,
  parent: DirectoryObjectRecord | null,
  newRdnValue: string | null,
  allocator: { value: number },
  now: number
): void {
  if (newRdnValue != null) {
    root.rdnValue = newRdnValue;
    root.attributes.name = stringValue(newRdnValue);
    root.attributes[root.rdnAttribute.toLowerCase()] = stringValue(newRdnValue);
  }
  root.parentId = parent?.id;
  const subtreeIds = new Set(subtree.map(object => object.id));
  for (const object of subtree) {
    if (object.id === root.id) {
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + (parent ? ',' + parent.distinguishedName : '');
    } else {
      const currentParent = object.parentId ? replica.objects[object.parentId] : undefined;
      if (!currentParent || !subtreeIds.has(currentParent.id)) continue;
      object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue)
        + ',' + currentParent.distinguishedName;
    }
    object.modifiedAt = now;
    object.usnChanged = ++allocator.value;
  }
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function synchronizeDirectoryUsn(lab: LabRecord, dcId: string, allocator: { value: number }): void {
  for (const replica of Object.values(lab.runtimeState.directoryReplicas)) {
    if (replica.domainControllerId !== dcId) continue;
    replica.highestCommittedUsn = Math.max(replica.highestCommittedUsn, allocator.value);
    replica.upToDatenessVector[replica.invocationId] = Math.max(replica.upToDatenessVector[replica.invocationId] || 0, allocator.value);
  }
}

type DirectoryGroupScope = 'global' | 'universal' | 'domain-local';
type MembershipSource = 'linked' | 'primary-group';

interface DirectoryGroupTypeInfo {
  scope: DirectoryGroupScope;
  securityEnabled: boolean;
}

interface GroupMemberProjection {
  object: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaGroupIds: string[];
}

interface MemberOfProjection {
  group: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaObjectIds: string[];
}

function groupTypeInfoFromValue(value: number): DirectoryGroupTypeInfo | null {
  const flags = value >>> 0;
  const scopeBits = flags & 0x0000000e;
  const scope: DirectoryGroupScope | null = scopeBits === 0x2
    ? 'global'
    : scopeBits === 0x4
      ? 'domain-local'
      : scopeBits === 0x8
        ? 'universal'
        : null;
  return scope ? { scope, securityEnabled: (flags & 0x80000000) !== 0 } : null;
}

function groupTypeInfo(group: DirectoryObjectRecord): DirectoryGroupTypeInfo | null {
  if (!group.objectClasses.includes('group')) return null;
  const value = group.attributes.groupType?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? groupTypeInfoFromValue(value.value) : null;
}

function isUserOrComputer(object: DirectoryObjectRecord): boolean {
  return object.objectClasses.includes('user') || object.objectClasses.includes('computer');
}

function primaryGroupIdOf(object: DirectoryObjectRecord): number | null {
  const value = object.attributes.primaryGroupID?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}

function groupRidForDomain(group: DirectoryObjectRecord, domainSid: string): number | null {
  const prefix = domainSid + '-';
  if (!group.objectSid?.startsWith(prefix)) return null;
  const ridText = group.objectSid.slice(prefix.length);
  if (!/^\d+$/.test(ridText)) return null;
  const rid = Number(ridText);
  return Number.isSafeInteger(rid) && rid > 0 ? rid : null;
}

function findPrimaryGroupByRid(replica: DirectoryReplicaState, domainSid: string, rid: number): DirectoryObjectRecord | null {
  const sid = domainSid + '-' + rid;
  return Object.values(replica.objects).find(object =>
    object.lifecycle === 'live' && object.objectClasses.includes('group') && object.objectSid === sid
  ) || null;
}

function isPrimaryGroupMember(group: DirectoryObjectRecord, member: DirectoryObjectRecord, domainSid: string): boolean {
  const groupRid = groupRidForDomain(group, domainSid);
  return groupRid != null && primaryGroupIdOf(member) === groupRid;
}

function groupScopeAllowsMember(parentScope: DirectoryGroupScope, memberScope: DirectoryGroupScope): boolean {
  if (parentScope === 'global') return memberScope === 'global';
  if (parentScope === 'universal') return memberScope === 'global' || memberScope === 'universal';
  return true;
}

function wouldCreateGroupCycle(replica: DirectoryReplicaState, parentGroupId: string, memberGroupId: string): boolean {
  const pending: Array<{ groupId: string; depth: number }> = [{ groupId: memberGroupId, depth: 0 }];
  const visited = new Set<string>();
  while (pending.length) {
    const current = pending.pop()!;
    if (current.groupId === parentGroupId) return true;
    if (visited.has(current.groupId)) continue;
    visited.add(current.groupId);
    if (current.depth >= 32) return true;
    for (const link of Object.values(replica.linkedValues)) {
      if (link.kind !== 'member' || link.sourceObjectId !== current.groupId) continue;
      const target = replica.objects[link.targetObjectId];
      if (target?.lifecycle === 'live' && target.objectClasses.includes('group')) {
        pending.push({ groupId: target.id, depth: current.depth + 1 });
      }
    }
  }
  return visited.size > 10000;
}

function directGroupMembers(replica: DirectoryReplicaState, group: DirectoryObjectRecord, domainSid: string): GroupMemberProjection[] {
  const members = new Map<string, GroupMemberProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.sourceObjectId !== group.id) continue;
    const object = replica.objects[link.targetObjectId];
    if (!object || object.lifecycle !== 'live') continue;
    members.set(object.id, { object, membershipTypes: ['linked'], viaGroupIds: [group.id] });
  }
  const groupRid = groupRidForDomain(group, domainSid);
  if (groupRid != null) {
    for (const object of Object.values(replica.objects)) {
      if (object.lifecycle !== 'live' || !isUserOrComputer(object) || primaryGroupIdOf(object) !== groupRid) continue;
      const existing = members.get(object.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        members.set(object.id, { object, membershipTypes: ['primary-group'], viaGroupIds: [group.id] });
      }
    }
  }
  return [...members.values()];
}

function listGroupMembers(replica: DirectoryReplicaState, rootGroup: DirectoryObjectRecord, domainSid: string, recursive: boolean): GroupMemberProjection[] {
  const results = new Map<string, GroupMemberProjection>();
  const pending: Array<{ groupId: string; depth: number; path: string[] }> = [
    { groupId: rootGroup.id, depth: 0, path: [] }
  ];
  const visitedGroups = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedGroups.has(current.groupId)) continue;
    visitedGroups.add(current.groupId);
    const group = replica.objects[current.groupId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    const path = [...current.path, group.id];
    for (const member of directGroupMembers(replica, group, domainSid)) {
      const existing = results.get(member.object.id);
      if (existing) {
        for (const source of member.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const groupId of path) if (!existing.viaGroupIds.includes(groupId)) existing.viaGroupIds.push(groupId);
      } else {
        results.set(member.object.id, { object: member.object, membershipTypes: [...member.membershipTypes], viaGroupIds: path });
      }
      if (recursive && member.object.objectClasses.includes('group') && current.depth < 32) {
        pending.push({ groupId: member.object.id, depth: current.depth + 1, path });
      }
    }
  }
  return [...results.values()].sort((left, right) => left.object.distinguishedName.localeCompare(right.object.distinguishedName));
}

function directMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string): MemberOfProjection[] {
  const groups = new Map<string, MemberOfProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.targetObjectId !== object.id) continue;
    const group = replica.objects[link.sourceObjectId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    groups.set(group.id, { group, membershipTypes: ['linked'], viaObjectIds: [object.id] });
  }
  const primaryGroupId = primaryGroupIdOf(object);
  if (primaryGroupId != null) {
    const group = findPrimaryGroupByRid(replica, domainSid, primaryGroupId);
    if (group) {
      const existing = groups.get(group.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        groups.set(group.id, { group, membershipTypes: ['primary-group'], viaObjectIds: [object.id] });
      }
    }
  }
  return [...groups.values()];
}

function listObjectMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string, recursive: boolean): MemberOfProjection[] {
  const results = new Map<string, MemberOfProjection>();
  const pending: Array<{ objectId: string; depth: number; path: string[] }> = [
    { objectId: object.id, depth: 0, path: [] }
  ];
  const visitedObjects = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedObjects.has(current.objectId)) continue;
    visitedObjects.add(current.objectId);
    const currentObject = replica.objects[current.objectId];
    if (!currentObject || currentObject.lifecycle !== 'live') continue;
    const path = [...current.path, current.objectId];
    for (const membership of directMemberOfGroups(replica, currentObject, domainSid)) {
      const existing = results.get(membership.group.id);
      if (existing) {
        for (const source of membership.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const objectId of path) if (!existing.viaObjectIds.includes(objectId)) existing.viaObjectIds.push(objectId);
      } else {
        results.set(membership.group.id, { group: membership.group, membershipTypes: [...membership.membershipTypes], viaObjectIds: path });
      }
      if (recursive && current.depth < 32) pending.push({ objectId: membership.group.id, depth: current.depth + 1, path });
    }
  }
  return [...results.values()].sort((left, right) => left.group.distinguishedName.localeCompare(right.group.distinguishedName));
}

// Internal transaction helper. Caller is responsible for revalidating the
// selected DC, credentials, revisions and CreateChild permission.
export function stageDomainJoinAccount(
  lab: LabRecord, machineId: string, computerName: string, dc: DomainControllerState, domain: DomainState,
  replica: DirectoryReplicaState, parent: DirectoryObjectRecord, credential: MachineTrustPair,
  actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string }> {
  const machine = lab.runtimeState.machines[machineId];
  const machineName = String(computerName || '').trim().toUpperCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(machineName) || /^\d+$/.test(machineName)) {
    return failure('DIRECTORY_INVALID_REQUEST', 'The Runtime computer name must be a valid 1 to 15 character Windows name.');
  }
  if (!machine) return failure('DIRECTORY_NOT_FOUND', 'The member Machine does not exist.');
  const fqdn = machineName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  if (machine.domainMembership) return failure('DIRECTORY_OBJECT_EXISTS', 'A membership preparation already exists.');
  const attributes = {
    name: stringValue(machineName), cn: stringValue(machineName),
    sAMAccountName: stringValue(machineName + '$'), dNSHostName: stringValue(fqdn),
    servicePrincipalName: ['HOST/' + machineName, 'HOST/' + fqdn, 'RestrictedKrbHost/' + machineName, 'RestrictedKrbHost/' + fqdn].map(value => ({ type: 'string' as const, value })),
    userAccountControl: integerValue(4098), primaryGroupID: integerValue(515)
  };
  const spns = new Set(attributes.servicePrincipalName.map(v => v.value.toLowerCase()));
  const candidates = Object.values(replica.objects).filter(object => object.lifecycle === 'live' &&
    ((object.parentId === parent.id && object.rdnValue.toLowerCase() === machineName.toLowerCase()) ||
      object.attributes.sAMAccountName?.some(v => v.type === 'string' && v.value.toLowerCase() === (machineName + '$').toLowerCase()) ||
      object.attributes.dNSHostName?.some(v => v.type === 'string' && v.value.toLowerCase() === fqdn) ||
      object.attributes.servicePrincipalName?.some(v => v.type === 'string' && spns.has(v.value.toLowerCase()))));
  if (candidates.length > 1) return failure('DIRECTORY_OBJECT_EXISTS', 'Multiple Computer objects match this machine identity.');
  const existing = candidates[0];
  const primary = findPrimaryGroupByRid(replica, domain.domainSid, 515);
  const groupType = primary && groupTypeInfo(primary);
  if (!primary || !groupType || groupType.scope !== 'global' || !groupType.securityEnabled) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'Domain Computers must be a live security-enabled Global Group.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(r => r.domainControllerId === dc.id).map(r => r.highestCommittedUsn)) };
  let object: DirectoryObjectRecord;
  let reusedExistingAccount = false;
  if (existing) {
    const existingSam = existing.attributes.sAMAccountName?.find(v => v.type === 'string');
    const existingDns = existing.attributes.dNSHostName?.find(v => v.type === 'string');
    const existingUac = existing.attributes.userAccountControl?.find(v => v.type === 'integer');
    const metadata = replica.attributeReplicationMetadata[existing.id + ':unicodepwd'];
    if (!existing.objectClasses.includes('computer') || existing.parentId !== parent.id ||
      existing.rdnValue.toLowerCase() !== machineName.toLowerCase() ||
      existingSam?.value.toLowerCase() !== (machineName + '$').toLowerCase() ||
      existingDns?.value.toLowerCase() !== fqdn ||
      existingUac?.type !== 'integer' || (existingUac.value & 0x1000) === 0 || (existingUac.value & 2) === 0 ||
      existing.machineTrustRef || existing.credentialRef || !metadata) {
      return failure('DIRECTORY_OBJECT_EXISTS', 'A matching Computer object exists but is not a reusable disabled domain member account.');
    }
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes, existing.id);
    if (unique) return { ok: false, error: unique };
    const usn = ++allocator.value;
    existing.attributes = { ...existing.attributes, ...attributes };
    existing.machineTrustRef = credential.dc;
    existing.modifiedAt = now;
    existing.usnChanged = usn;
    metadata.version += 1;
    metadata.originatingChangeTime = now;
    metadata.originatingInvocationId = replica.invocationId;
    metadata.originatingUsn = usn;
    metadata.localUsn = usn;
    object = existing;
    reusedExistingAccount = true;
  } else {
    const unique = validateUniqueDirectoryAttributes(lab, replica.partitionId, attributes);
    if (unique) return { ok: false, error: unique };
    const rid = domain.ridAllocation.nextRid;
    if (rid > (domain.ridAllocation.poolEnd || 0xffffffff)) return failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID pool is exhausted.');
    domain.ridAllocation.nextRid = rid + 1;
    object = addObject(replica, replica.partitionId, domain.domainSid, now, allocator,
      DIRECTORY_CLASS_CATALOG.computer.objectClasses, 'CN', machineName, parent, attributes,
      { objectSid: domain.domainSid + '-' + rid });
    object.machineTrustRef = credential.dc;
    replica.attributeReplicationMetadata[object.id + ':unicodepwd'] = {
      objectId: object.id, attributeName: 'unicodePwd', version: 1,
      originatingChangeTime: now, originatingInvocationId: replica.invocationId,
      originatingUsn: object.usnChanged, localUsn: object.usnChanged
    };
  }
  machine.domainMembership = { kind: 'account-provisioned', phase:'account-provisioned',
    secureChannelState:'not-established',domainId: domain.id,
    domainControllerId: dc.id, computerObjectId: object.id, computerName: machineName,
    preparedAt: now, machineTrustRef: credential.member };
  machine.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-join.account-provisioned',
    { machineId, domainId: domain.id, computerObjectId: object.id, trustEstablished: false, reusedExistingAccount }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: object.id }, directoryRevision: lab.runtimeState.directoryRevision };
}
function sameMachineTrustReference(a:MachineTrustReference|undefined,b:MachineTrustReference|undefined):boolean{
  return !!a&&!!b&&a.id===b.id&&a.pairId===b.pairId&&a.generation===b.generation&&
    a.endpoint===b.endpoint&&a.format===b.format;
}

// Internal transaction helper. The caller must have authenticated the existing
// secure channel and atomically rotated the encrypted member/DC vault pair.
export function disableDomainJoinMachineAccount(
  lab: LabRecord, machineId: string, expectedMemberReference: MachineTrustReference,
  expectedDcReference: MachineTrustReference, actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string; userAccountControl: number; accountRetained: true }> {
  const machine = lab.runtimeState.machines[machineId], membership = machine?.domainMembership;
  if (!machine || !membership?.machineTrustRef) return failure('DIRECTORY_NOT_FOUND', 'The machine has no domain membership.');
  if (membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
    return failure('DIRECTORY_REVISION_CONFLICT', 'Only a joined machine with an established secure channel can leave the Domain.');
  }
  if (!sameMachineTrustReference(membership.machineTrustRef, expectedMemberReference) ||
    expectedMemberReference.endpoint !== 'member' || expectedDcReference.endpoint !== 'dc' ||
    expectedMemberReference.pairId !== expectedDcReference.pairId ||
    expectedMemberReference.generation !== expectedDcReference.generation ||
    expectedMemberReference.id === expectedDcReference.id) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The member/DC machine-trust pair changed before Domain Leave.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica = domain && dc && dc.domainId === domain.id
    ? Object.values(lab.runtimeState.directoryReplicas).find(value =>
      value.domainControllerId === dc.id && value.partitionId === domain.namingContextPartitionId && value.mode === 'writable')
    : undefined;
  const account = replica?.objects[membership.computerObjectId];
  if (!domain || !dc || !replica || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')) {
    return failure('DIRECTORY_NOT_FOUND', 'The joined Computer account or writable Domain NC is unavailable.');
  }
  if (!account.machineTrustRef || !sameMachineTrustReference(account.machineTrustRef, expectedDcReference) || account.credentialRef) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The Domain Computer account no longer matches the established machine-trust pair.');
  }
  const uac = account.attributes.userAccountControl?.find(value => value.type === 'integer');
  const metadata = replica.attributeReplicationMetadata[account.id + ':useraccountcontrol'];
  if (!uac || uac.type !== 'integer' || (uac.value & 0x1000) === 0 || (uac.value & 2) !== 0 || !metadata) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'The Computer account is not an enabled workstation-trust account with replication metadata.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value => value.domainControllerId === dc.id).map(value => value.highestCommittedUsn)) };
  const usn = ++allocator.value;
  const disabledValue = uac.value | 2;
  account.attributes.userAccountControl = [{ type: 'integer', value: disabledValue }];
  account.modifiedAt = now;
  account.usnChanged = usn;
  metadata.version += 1;
  metadata.originatingChangeTime = now;
  metadata.originatingInvocationId = replica.invocationId;
  metadata.originatingUsn = usn;
  metadata.localUsn = usn;
  delete account.machineTrustRef;
  delete machine.domainMembership;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  machine.revision += 1;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-leave.completed', {
    machineId, domainId: domain.id, computerObjectId: account.id,
    previousUserAccountControl: uac.value, userAccountControl: disabledValue,
    computerAccountDeleted: false, machineTrustInvalidated: true
  }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: account.id, userAccountControl: disabledValue, accountRetained: true },
    directoryRevision: lab.runtimeState.directoryRevision };
}

export function rotateDomainJoinMachineTrust(
  lab:LabRecord,machineId:string,currentPair:MachineTrustPair,nextPair:MachineTrustPair,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no paired domain-join credential.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  if(currentPair.member.endpoint!=='member'||currentPair.dc.endpoint!=='dc'||
    currentPair.member.pairId!==currentPair.dc.pairId||
    currentPair.member.generation!==currentPair.dc.generation||
    !sameMachineTrustReference(membership.machineTrustRef,currentPair.member))
    return failure('DIRECTORY_REVISION_CONFLICT','The member machine-trust reference changed before password rotation.');
  if(nextPair.member.endpoint!=='member'||nextPair.dc.endpoint!=='dc'||
    nextPair.member.pairId!==nextPair.dc.pairId||nextPair.member.generation!==nextPair.dc.generation||
    nextPair.member.pairId===currentPair.member.pairId||
    nextPair.member.generation!==currentPair.member.generation+1||
    nextPair.dc.generation!==currentPair.dc.generation+1||
    nextPair.member.format!=='utf16le-machine-password'||nextPair.dc.format!=='utf16le-machine-password')
    return failure('DIRECTORY_SCHEMA_VIOLATION','The replacement machine-trust generation is invalid.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  if(!sameMachineTrustReference(account.machineTrustRef,currentPair.dc))
    return failure('DIRECTORY_REVISION_CONFLICT','The DC machine-trust reference changed before password rotation.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  const metadataKey=account.id+':unicodepwd';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The unicodePwd replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  account.machineTrustRef=nextPair.dc;
  membership.machineTrustRef=nextPair.member;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.machine-password-rotated',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:nextPair.dc.generation
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

// The member must first receive a disabled Computer object. Enabling it is a
// separate authorized directory mutation, not an incidental side effect of
// object creation or a test fixture edit.
export function enableDomainJoinMachineAccount(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string;userAccountControl:number}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')!=='account-provisioned')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine account is not awaiting enablement.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The member trust reference changed before account enablement.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  const dcReference=account.machineTrustRef;
  if(!dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||dcReference.id===expectedMemberReference.id||
    account.credentialRef)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The member and DC machine-trust references are not a valid pair.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&0x1000)===0||(uac.value&2)===0)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The Computer account is not in the expected disabled workstation-trust state.');
  const metadataKey=account.id+':useraccountcontrol';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The userAccountControl replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  const enabledValue=uac.value&~2;
  account.attributes.userAccountControl=[{type:'integer',value:enabledValue}];
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.account-enabled',{
    machineId,domainId:domain.id,computerObjectId:account.id,
    previousUserAccountControl:uac.value,userAccountControl:enabledValue
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id,userAccountControl:enabledValue},
    directoryRevision:lab.runtimeState.directoryRevision};
}

// Called only after the Host has verified mutual Netlogon authentication and
// both GetCapabilities authenticators. A new machine password invalidates
// this state and requires the channel to be established again.
export function markDomainJoinSecureChannelEstablished(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','A disabled Computer account cannot establish a machine secure channel.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine-trust generation changed during secure-channel establishment.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  const dcReference=account?.machineTrustRef;
  const uac=account?.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer')||
    !dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_REVISION_CONFLICT','The enabled Computer account no longer matches the authenticated machine trust.');
  if(membership.phase==='joined'&&membership.secureChannelState==='established')
    return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
  if(membership.phase!=='account-enabled')
    return failure('DIRECTORY_REVISION_CONFLICT','The membership lifecycle is not ready to establish its secure channel.');
  membership.phase='joined';
  membership.secureChannelState='established';
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.secure-channel-established',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:expectedMemberReference.generation
  },dc.id);
  event.actorSid=account.objectSid??'S-1-5-18';
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

function isPendingJoinAccount(lab: LabRecord, objectId: string): boolean {
  return Object.values(lab.runtimeState.machines).some(m => m.domainMembership?.computerObjectId === objectId);
}

export class DirectoryEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault = new SecretVault(),
    private readonly now: () => number = () => Date.now()
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    operation: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID(),
    authContext?: DirectoryAuthContext
  ): Promise<DirectoryEngineResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = DirectoryEngineRequestSchema.safeParse({ operation, arguments: args });
    if (!parsed.success) {
      return failure('DIRECTORY_INVALID_REQUEST', 'The Directory Engine request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      });
    }

    if (parsed.data.operation === 'forest.preflight') {
      const request = parsed.data.arguments;
      try {
        const lab = await this.repository.getLab(labId);
        const preflight = preflightFailure(lab, callerMachineId, runtimeId, this.now());
        if (preflight) return { ok: false, error: preflight };
        const dnsName = normalizeDomainDnsName(request.domainDnsName);
        const netbiosName = normalizeNetbiosName(request.netbiosName);
        if (!dnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
        if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');
        const functionalLevel = request.functionalLevel || 'WindowsServer2025';
        const forests = Object.values(lab.runtimeState.forests);
        const domains = Object.values(lab.runtimeState.domains);
        const controllers = Object.values(lab.runtimeState.domainControllers);
        if (!forests.length && !domains.length && !controllers.length) {
          return { ok: true, result: { mode: 'create' }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        // This is a read-only recovery hint, not a second bootstrap. Only the
        // same single forest, domain and DC can be resumed by its own Runtime.
        const dc = controllers.find(item => item.machineId === callerMachineId);
        const domain = dc && lab.runtimeState.domains[dc.domainId];
        const forest = domain && lab.runtimeState.forests[domain.forestId];
        if (forests.length !== 1 || domains.length !== 1 || controllers.length !== 1
          || !dc || !domain || !forest || dc.promotionState === 'failed'
          || domain.dnsName !== dnsName || domain.netbiosName !== netbiosName
          || forest.functionalLevel !== functionalLevel || domain.functionalLevel !== functionalLevel) {
          return failure('DIRECTORY_FOREST_EXISTS', 'A different Forest or Domain Controller already exists in this Lab.');
        }
        return {
          ok: true, result: { mode: 'resume', domain, domainController: dc },
          directoryRevision: lab.runtimeState.directoryRevision
        };
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The Forest prerequisites could not be read.');
      }
    }

    if (parsed.data.operation === 'forest.bootstrap') {
      const bootstrapArguments = parsed.data.arguments;
      let secretRef: SecretRef;
      try {
        secretRef = await this.secretVault.create(labId, 'dsrm-password', bootstrapArguments.dsrmPassword, callerMachineId);
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED', cause instanceof Error ? cause.message : 'The DSRM SecretRef could not be created.');
      }
      try {
        const result = await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const value = createForest(current, callerMachineId, runtimeId, bootstrapArguments, secretRef, this.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await this.secretVault.delete(labId, secretRef, callerMachineId);
        return result;
      } catch (cause) {
        await this.secretVault.delete(labId, secretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Forest could not be persisted.');
      }
    }

    const checkAccess = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requestedAccessMask: number,
      objectTypeGuid?: string,
      objectTypePath?: string[]
    ): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } => {
      // Calls without an Auth Context are reserved for trusted Host bootstrap/
      // provisioning code. WinLabRuntimeAdapter requires a live context for
      // every user-originated Directory mutation.
      if (!authContext) return { granted: true };
      if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) return { granted: false };
      return checkDirectoryObjectAccess(replica, object, authContext, requestedAccessMask, objectTypeGuid, objectTypePath);
    };

    // Hosted Runtime requires a live Host Auth Context for directory data
    // reads. Calls without a context here remain trusted Host-internal calls.
    // This deliberately conservative v1 visibility model requires ListChildren
    // on the ancestor chain, rather than simulating optional AD List Object mode.
    const isReadableIdentity = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean => {
      if (!authContext) return true;
      if (object.lifecycle !== 'live' || replica.domainControllerId !== authContext.domainControllerId) return false;
      const visited = new Set<string>([object.id]);
      let parentId = object.parentId;
      while (parentId) {
        if (visited.has(parentId) || visited.size > 256) return false;
        visited.add(parentId);
        const parent = replica.objects[parentId];
        if (!parent || parent.lifecycle !== 'live'
          || !checkAccess(lab, replica, parent, DirectoryAccessMask.ListChildren).granted) return false;
        parentId = parent.parentId;
      }
      return true;
    };

    const canReadAttribute = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: string): boolean => {
      if (!authContext) return true;
      const name = attribute.toLowerCase();
      if (DIRECTORY_IDENTITY_READ_FIELDS.has(name)) return true;
      const path = getDirectoryAttributeObjectTypePath(object, attribute);
      if (!path.length) return false;
      return checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    const projectReadableObject = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): DirectoryObjectRecord | null => {
      if (!authContext) return object;
      if (!isReadableIdentity(lab, replica, object)
        || !checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty).granted) return null;
      const { credentialRef: _credentialRef, machineTrustRef: _machineTrustRef, ...record } = object;
      const attributes: DirectoryObjectRecord['attributes'] = {};
      for (const [name, values] of Object.entries(object.attributes)) {
        // Identity fields are derived below, never copied from arbitrary
        // stored attributes. Unknown attribute GUIDs are withheld in v1.
        if (DIRECTORY_IDENTITY_READ_FIELDS.has(name.toLowerCase())) continue;
        if (canReadAttribute(lab, replica, object, name)) attributes[name] = values;
      }
      attributes.name = stringValue(object.rdnValue);
      attributes[object.rdnAttribute.toLowerCase()] = stringValue(object.rdnValue);
      return { ...record, attributes };
    };

    const mutationObjectResult = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord) =>
      projectReadableObject(lab, replica, object) || { id: object.id, redacted: true };

    const canReadDescriptor = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean =>
      !authContext || (isReadableIdentity(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadControl).granted);

    const canReadSacl = (): boolean => !authContext
      || authContext.principalSid === 'S-1-5-18'
      || authContext.tokenSids.includes('S-1-5-32-544');

    const visibleDescriptor = (descriptor: SecurityDescriptor) => !authContext ? descriptor : {
      ...descriptor,
      sacl: canReadSacl() ? descriptor.sacl : [],
      saclReadable: canReadSacl()
    };

    const canReadMembership = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: 'member' | 'memberof'): boolean => {
      if (!authContext) return true;
      const path = [...getDirectoryObjectClassGuidPath(object.objectClasses).slice(-1), ...DIRECTORY_MEMBERSHIP_READ_GUIDS[attribute]];
      return !!projectReadableObject(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    // member / memberOf are linked attributes in AD DS, not ordinary values in
    // the writable attribute bag. Project only direct links and apply the same
    // visibility checks used by the dedicated membership read operations.
    const projectSearchObject = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requiredLinkedAttributes: string[] = []
    ): DirectoryObjectRecord | null => {
      const projected = projectReadableObject(lab, replica, object);
      if (!projected) return null;
      const attributes = { ...projected.attributes };
      delete attributes.member;
      delete attributes.memberOf;

      const linkedDns = (attribute: 'member' | 'memberof'): DirectoryAttributeValue[] | null => {
        if (!canReadMembership(lab, replica, object, attribute)) return null;
        const relatedIds = Object.values(replica.linkedValues)
          .filter(link => link.kind === 'member' && (attribute === 'member'
            ? link.sourceObjectId === object.id : link.targetObjectId === object.id))
          .map(link => attribute === 'member' ? link.targetObjectId : link.sourceObjectId);
        const values: DirectoryAttributeValue[] = [];
        for (const relatedId of relatedIds) {
          const related = replica.objects[relatedId];
          if (!related || related.lifecycle !== 'live' || !projectReadableObject(lab, replica, related)) return null;
          if (attribute === 'memberof' && !canReadMembership(lab, replica, related, 'member')) return null;
          values.push({ type: 'dn', value: related.distinguishedName });
        }
        return values;
      };

      if (object.objectClasses.includes('group')) {
        const memberValues = linkedDns('member');
        if (memberValues === null && requiredLinkedAttributes.includes('member')) return null;
        if (memberValues !== null) attributes.member = memberValues;
      } else if (requiredLinkedAttributes.includes('member')) {
        // A non-Group has no member attribute; this is a real absence, not
        // an unreadable linked-value projection.
        delete attributes.member;
      }
      const memberOfValues = linkedDns('memberof');
      if (memberOfValues === null && requiredLinkedAttributes.includes('memberof')) return null;
      if (memberOfValues !== null) attributes.memberOf = memberOfValues;
      return { ...projected, attributes };
    };

    if (parsed.data.operation === 'security-descriptor.audit-check') {
      const auditArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for SACL auditing.');
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, this.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.'), changed: false };
          }
          const domain = current.runtimeState.domains[authContext.domainId];
          const locatedReplica = domain ? Object.values(current.runtimeState.directoryReplicas).find(candidate =>
            candidate.domainControllerId === authContext.domainControllerId
            && candidate.partitionId === domain.namingContextPartitionId
            && !!candidate.objects[auditArguments.objectId]
          ) : undefined;
          const object = locatedReplica?.objects[auditArguments.objectId];
          if (!locatedReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The audited Directory Object does not exist on the authenticated Domain Controller.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? locatedReplica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The audited object has no Security Descriptor.'), changed: false };
          if (!descriptor.controlFlags.includes('SACL_PRESENT')) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const inherited = computeInheritedAces(locatedReplica, object, 'sacl');
          if (!inherited.ok) return { value: failure('DIRECTORY_NOT_SUPPORTED', inherited.message), changed: false };
          const token = new Set([authContext.principalSid, ...authContext.tokenSids].map(value => value.toUpperCase()));
          const objectTypeGuids = new Set(getDirectoryObjectClassGuids(object));
          for (const attributeName of auditArguments.attributeNames) {
            for (const guid of getDirectoryAttributeObjectTypePath(object, attributeName)) objectTypeGuids.add(guid.toLowerCase());
          }
          const aces = [...descriptor.sacl, ...inherited.aces];
          const matched = aces.map((ace, index) => ({ ace, index })).filter(({ ace }) => {
            const auditFlags = ace.auditFlags || ['success', 'failure'];
            const objectTypeMatches = !ace.objectTypeGuid
              || objectTypeGuids.has(ace.objectTypeGuid.replace(/[{}]/g, '').toLowerCase());
            return ace.aceType === 'audit'
              && token.has(ace.trusteeSid.toUpperCase())
              && auditFlags.includes(auditArguments.outcome)
              && objectTypeMatches
              && (mapGenericRights(ace.accessMask) & auditArguments.requestedAccessMask) !== 0
              && !ace.propagationFlags.includes('inherit-only');
          });
          if (!matched.length) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const sequence = current.runtimeState.directoryEventSequence + 1;
          current.runtimeState.directoryEventSequence = sequence;
          const event = {
            id: makeId('directory-event'),
            labId: current.metadata.id,
            domainControllerId: authContext.domainControllerId,
            actorSid: authContext.principalSid,
            correlationId,
            sequence,
            simulatedAt: this.now(),
            recordedAt: this.now(),
            type: 'directory.object.access.audited',
            payload: {
              objectId: object.id,
              distinguishedName: object.distinguishedName,
              principalSid: authContext.principalSid,
              requestedAccessMask: auditArguments.requestedAccessMask,
              outcome: auditArguments.outcome,
              matchedAceIndexes: matched.map(item => item.index),
              matchedTrustees: [...new Set(matched.map(item => item.ace.trusteeSid))]
            }
          };
          current.runtimeState.directoryEvents.push(event);
          if (current.runtimeState.directoryEvents.length > 2000) current.runtimeState.directoryEvents.shift();
          return { value: { ok: true, result: { objectId: object.id, matched: true,
            matchedAceIndexes: matched.map(item => item.index), eventId: event.id },
            directoryRevision: current.runtimeState.directoryRevision }, changed: true };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'SACL audit evaluation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.access-check') {
      const accessArguments = parsed.data.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for AccessCheck.');
      try {
        const lab = await this.repository.getLab(labId);
        if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
        }
        const located = Object.values(lab.runtimeState.directoryReplicas)
          .map(replica => ({ replica, object: replica.objects[accessArguments.objectId] }))
          .find(item => !!item.object);
        if (!located || !located.object || located.object.lifecycle !== 'live') {
          return failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.');
        }
        if (!canReadDescriptor(lab, located.replica, located.object)) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading AccessCheck diagnostics requires READ_CONTROL on the object.');
        }
        const descriptor = located.object.securityDescriptorId
          ? located.replica.securityDescriptors[located.object.securityDescriptorId]
          : undefined;
        if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.');
        const inherited = computeInheritedAces(located.replica, located.object, 'dacl');
        if (!inherited.ok) return failure('DIRECTORY_NOT_SUPPORTED', inherited.message);
        const attributeDefinition = accessArguments.objectTypeGuid
          ? Object.values(DIRECTORY_ATTRIBUTE_CATALOG).find(attribute =>
              attribute.schemaIdGuid.toLowerCase() === accessArguments.objectTypeGuid?.toLowerCase())
          : undefined;
        const propertyOnly = (accessArguments.requestedAccessMask
          & ~(DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty)) === 0;
        const result = evaluateDirectoryAccess({
          descriptor, object: located.object,
          principalSid: authContext.principalSid,
          tokenSids: authContext.tokenSids,
          requestedAccessMask: accessArguments.requestedAccessMask,
          objectTypeGuid: accessArguments.objectTypeGuid,
          ...(propertyOnly && attributeDefinition
            ? { objectTypePath: getDirectoryAttributeObjectTypePath(located.object, attributeDefinition.ldapDisplayName) }
            : {}),
          inheritedAces: inherited.aces
        });
        return { ok: true, result: { ...result, objectId: located.object.id, principalSid: authContext.principalSid }, directoryRevision: lab.runtimeState.directoryRevision };
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'AccessCheck could not be completed.');
      }
    }

    if (parsed.data.operation === 'gpo.gpt.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy updates require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[updateArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; policy updates are not supported for this GPO.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const path = updateArguments.relativePath.replace(/\\/g, '/');
          const segments = path.split('/');
          if (path !== updateArguments.relativePath || segments.length < 2
            || segments.some(segment => !segment || segment === '.' || segment === '..'
              || !/^[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?$/.test(segment))
            || segments[0].toLowerCase() !== (updateArguments.category === 'user' ? 'user' : 'machine')
            || segments.some(segment => segment.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO policy paths must be relative to the selected User or Machine GPT folder and cannot contain traversal or reserved file names.'), changed: false };
          }
          const decodedContent = decodeBase64Bytes(updateArguments.contentBase64);
          if (!decodedContent || decodedContent.length > 3_000_000) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The policy content must be canonical Base64 and no larger than 3 MB.'), changed: false };
          }
          const registryPolicyPath = (updateArguments.category === 'user' ? 'User/Registry.pol' : 'Machine/Registry.pol');
          const isRegistryPolicyFile = path.toLowerCase() === registryPolicyPath.toLowerCase();
          let extensionAttribute: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames' | null = null;
          let extensionEnabled = false;
          if (isRegistryPolicyFile) {
            if (!isValidRegistryPolicyFile(decodedContent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Registry.pol does not conform to the MS-GPREG version 1 message syntax.'), changed: false };
            }
            extensionAttribute = updateArguments.category === 'user'
              ? 'gPCUserExtensionNames' : 'gPCMachineExtensionNames';
            extensionEnabled = decodedContent.length > 8;
          }
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const currentVersion = versionAttribute?.value;
          if (typeof currentVersion !== 'number' || !Number.isInteger(currentVersion)
            || currentVersion < 0 || currentVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPC versionNumber is missing or invalid.'), changed: false };
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const gptIniPath = 'Policies/' + guidWithBraces + '/GPT.INI';
          const gptIniFile = sysvol.files[gptIniPath];
          const gptIniContent = gptIniFile?.contentBase64 ? decodeBase64Utf8(gptIniFile.contentBase64) : null;
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          if (!gptIniFile || gptIniFile.contentRef || !iniMatch || Number(iniMatch[1]) !== currentVersion
            || gptIniFile.version !== currentVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy updates are blocked until repaired.'), changed: false };
          }
          const versionPath = getDirectoryAttributeObjectTypePath(gpo, 'versionNumber');
          const permission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.WriteProperty, undefined, versionPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the GPC versionNumber attribute.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          let extensionListChanged = false;
          if (extensionAttribute) {
            const extensionPath = getDirectoryAttributeObjectTypePath(gpo, extensionAttribute);
            const extensionPermission = checkAccess(current, writer.replica, gpo,
              DirectoryAccessMask.WriteProperty, undefined, extensionPath);
            if (!extensionPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on the GPC ' + extensionAttribute + ' attribute.',
                extensionPermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const extensionUpdate = updateGpoExtensionNames(gpo, extensionAttribute, updateArguments.category, extensionEnabled);
            if (!extensionUpdate.ok) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO extension list is malformed; the Registry policy update was aborted.'), changed: false };
            }
            extensionListChanged = extensionUpdate.changed;
          }
          // MS-GPOL stores the User version in the upper 16 bits and the
          // Computer version in the lower 16 bits. A counter that wraps to
          // zero is reset to one (MS-GPOL 3.3.4.5 / 3.3.5.4).
          const userVersion = Math.floor(currentVersion / 0x10000);
          const computerVersion = currentVersion & 0xffff;
          const incrementVersion = (version: number) => {
            const next = (version + 1) & 0xffff;
            return next === 0 ? 1 : next;
          };
          const nextUserVersion = updateArguments.category === 'user'
            ? incrementVersion(userVersion) : userVersion;
          const nextComputerVersion = updateArguments.category === 'computer'
            ? incrementVersion(computerVersion) : computerVersion;
          const nextVersion = nextUserVersion * 0x10000 + nextComputerVersion;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const relativeFilePath = 'Policies/' + guidWithBraces + '/' + path;
          sysvol.files[relativeFilePath] = {
            path: relativeFilePath,
            contentBase64: updateArguments.contentBase64,
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.files[gptIniPath] = {
            path: gptIniPath,
            contentBase64: encodeBase64('[General]\r\nVersion=' + nextVersion + '\r\n'),
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.version += 1;
          gpo.attributes.versionNumber = integerValue(nextVersion);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':versionnumber';
          const previous = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'versionNumber',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          if (extensionAttribute && extensionListChanged) {
            const extensionMetadataKey = gpo.id + ':' + extensionAttribute.toLowerCase();
            const previousExtension = writer.replica.attributeReplicationMetadata[extensionMetadataKey];
            allocator.value += 1;
            writer.replica.attributeReplicationMetadata[extensionMetadataKey] = {
              objectId: gpo.id,
              attributeName: extensionAttribute,
              version: (previousExtension?.version || 0) + 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: allocator.value,
              localUsn: allocator.value
            };
          }
          gpo.usnChanged = allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.policy.updated', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            category: updateArguments.category,
            relativePath: path,
            gpcVersion: nextVersion,
            sysvolPath: relativeFilePath,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                category: updateArguments.category,
                relativePath: path,
                gpcVersion: nextVersion,
                gPCUserExtensionNames: gpo.attributes.gPCUserExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gPCMachineExtensionNames: gpo.attributes.gPCMachineExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gptIniPath,
                gptIniContentBase64: sysvol.files[gptIniPath].contentBase64,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO policy update could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.scope.options.update') {
      const optionsArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== optionsArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: optionsArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Block Inheritance changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[optionsArguments.scopeObjectId];
          if (!scope || scope.lifecycle !== 'live'
            || !scope.objectClasses.some(name => ['domaindns', 'organizationalunit'].includes(name.toLowerCase()))) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'Block Inheritance is supported only on Domain and Organizational Unit scopes.'), changed: false };
          }
          const optionsPath = getDirectoryAttributeObjectTypePath(scope, 'gPOptions');
          if (!optionsPath.length) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The gPOptions attribute is missing from the supported Directory Schema catalog.'), changed: false };
          const permission = checkAccess(current, writer.replica, scope,
            DirectoryAccessMask.WriteProperty, undefined, optionsPath);
          if (!permission.granted) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Changing Block Inheritance requires Write Property permission on gPOptions.',
            permission.result as unknown as Record<string, unknown>), changed: false };
          const previousOptions = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
          if (typeof previousOptions !== 'number' || !Number.isInteger(previousOptions)
            || previousOptions < 0 || previousOptions > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The scope gPOptions value is invalid.'), changed: false };
          }
          const nextOptions = (previousOptions & ~1) | (optionsArguments.blockInheritance ? 1 : 0);
          if (nextOptions === previousOptions) {
            return { value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: previousOptions,
              blockInheritance: (previousOptions & 1) !== 0, changed: false
            }, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          scope.attributes.gPOptions = integerValue(nextOptions);
          scope.modifiedAt = now;
          scope.usnChanged = ++allocator.value;
          const metadataKey = scope.id + ':gpoptions';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: scope.id,
            attributeName: 'gPOptions',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now,
            'directory.gpo.scope.options.updated', {
              scopeObjectId: scope.id,
              previousOptions,
              gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance
            }, writer.dc.id);
          return {
            value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance, changed: true
            }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy scope options could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.status.update') {
      const statusArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== statusArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: statusArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO status changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[statusArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const flagsPath = getDirectoryAttributeObjectTypePath(gpo, 'flags');
          if (!flagsPath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The flags attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, gpo,
            DirectoryAccessMask.WriteProperty, undefined, flagsPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Changing GPO status requires Write Property permission on the flags attribute.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const previousFlags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value;
          if (typeof previousFlags !== 'number' || !Number.isInteger(previousFlags)
            || previousFlags < 0 || previousFlags > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO flags attribute is missing or invalid.'), changed: false };
          }
          // Only bits 0 and 1 are defined by MS-GPOL. Preserve any
          // implementation-specific bits so changing one known state does
          // not silently destroy flags owned by a future extension.
          const nextFlags = ((previousFlags & ~3)
            | (statusArguments.userDisabled ? 1 : 0)
            | (statusArguments.computerDisabled ? 2 : 0)) >>> 0;
          if (nextFlags === previousFlags) {
            return {
              value: { ok: true, result: {
                gpoObjectId: gpo.id, flags: previousFlags,
                userDisabled: (previousFlags & 1) !== 0,
                computerDisabled: (previousFlags & 2) !== 0,
                changed: false
              }, directoryRevision: current.runtimeState.directoryRevision },
              changed: false
            };
          }
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          gpo.attributes.flags = integerValue(nextFlags);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':flags';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'flags',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.status.updated', {
            gpoObjectId: gpo.id,
            previousFlags,
            flags: nextFlags,
            userDisabled: statusArguments.userDisabled,
            computerDisabled: statusArguments.computerDisabled
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                flags: nextFlags,
                userDisabled: statusArguments.userDisabled,
                computerDisabled: statusArguments.computerDisabled,
                changed: true
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The GPO status could not be persisted.');
      }
    }

    if (parsed.data.operation === 'gpo.copy') {
      const copyArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== copyArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: copyArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO copying requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const source = writer.replica.objects[copyArguments.sourceGpoObjectId];
          if (!source || source.lifecycle !== 'live'
            || !source.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The source Group Policy Container does not exist.'), changed: false };
          }
          const sourceRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadProperty);
          const sourceControlRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadControl);
          if (!sourceRead.granted || !sourceControlRead.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Copying a GPO requires Read Property and Read Control on the source Group Policy Container.',
              { readProperty: sourceRead.result, readControl: sourceControlRead.result }), changed: false };
          }
          const sourceFunctionalityVersion = source.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          const sourceFlags = source.attributes.flags?.find(value => value.type === 'integer')?.value;
          const sourceDescriptor = source.securityDescriptorId
            ? writer.replica.securityDescriptors[source.securityDescriptorId] : undefined;
          if (sourceFunctionalityVersion !== 2 || typeof sourceFlags !== 'number'
            || !Number.isInteger(sourceFlags) || sourceFlags < 0 || sourceFlags > 0xffffffff
            || !sourceDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO functionality version, flags or Security Descriptor is invalid.'), changed: false };
          }
          const policies = source.parentId ? writer.replica.objects[source.parentId] : undefined;
          if (!policies || policies.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild,
            'f30e3bc2-9ff0-11d1-b603-0000f80367c1');
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.',
              createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const displayName = copyArguments.displayName.trim();
          if (Object.values(writer.replica.objects).some(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()))) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'A Group Policy Object with this display name already exists.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND',
            'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const sourceGuid = '{' + source.objectGuid.toUpperCase() + '}';
          const sourcePrefix = 'Policies/' + sourceGuid + '/';
          const sourceFiles = Object.entries(sysvol.files)
            .filter(([path]) => path.toLowerCase().startsWith(sourcePrefix.toLowerCase()));
          const gptIni = sourceFiles.find(([path]) => path.toLowerCase() === (sourcePrefix + 'GPT.INI').toLowerCase());
          if (!gptIni) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The source GPO has no GPT.INI file in the active SYSVOL Replica.'), changed: false };
          const sourceVersion = source.attributes.versionNumber?.find(value => value.type === 'integer')?.value;
          if (typeof sourceVersion !== 'number' || !Number.isInteger(sourceVersion)
            || sourceVersion < 0 || sourceVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO versionNumber attribute is missing or invalid.'), changed: false };
          }
          if (typeof gptIni[1].contentBase64 !== 'string') {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPT.INI content is missing.'), changed: false };
          }
          const gptBytes = decodeBase64Bytes(gptIni[1].contentBase64);
          const gptText = gptBytes ? new TextDecoder().decode(gptBytes) : '';
          const gptMatch = /^\[General\]\r?\nVersion=(\d+)\r?\n?$/.exec(gptText);
          if (!gptMatch || Number(gptMatch[1]) !== sourceVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPC versionNumber and GPT.INI Version do not match.'), changed: false };
          }
          let totalBytes = 0;
          const copiedFiles: Array<{ relativePath: string; contentBase64: string; version: number }> = [];
          const seenRelativePaths = new Set<string>();
          for (const [path, file] of sourceFiles) {
            const relativePath = path.slice(sourcePrefix.length);
            const normalizedPath = relativePath.toLowerCase();
            if (!relativePath || relativePath.split('/').some(segment =>
              !segment || segment === '.' || segment === '..' || segment.includes('\\'))
              || seenRelativePaths.has(normalizedPath)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains an unsafe or duplicate case-insensitive relative path.'), changed: false };
            }
            seenRelativePaths.add(normalizedPath);
            if (typeof file.contentBase64 !== 'string' || typeof file.version !== 'number'
              || !Number.isInteger(file.version) || file.version < 0) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains missing content or invalid file metadata.'), changed: false };
            }
            const bytes = decodeBase64Bytes(file.contentBase64);
            if (!bytes) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source SYSVOL file tree contains non-canonical Base64 content.'), changed: false };
            if ((normalizedPath === 'user/registry.pol' || normalizedPath === 'machine/registry.pol')
              && !isValidRegistryPolicyFile(bytes)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source GPO contains a Registry.pol file that does not conform to MS-GPREG.'), changed: false };
            }
            totalBytes += bytes.length;
            if (totalBytes > 20_000_000 || copiedFiles.length >= 2048) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED',
                'The source GPO exceeds the supported copy limits (20 MB / 2048 files).'), changed: false };
            }
            copiedFiles.push({
              relativePath,
              contentBase64: relativePath.toLowerCase() === 'gpt.ini'
                ? encodeBase64('[General]\r\nVersion=0\r\n') : file.contentBase64,
              version: relativePath.toLowerCase() === 'gpt.ini' ? 0 : file.version
            });
          }
          if (!copiedFiles.some(file => file.relativePath.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO file tree does not contain a valid GPT.INI entry.'), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const destinationPrefix = 'Policies/' + guidWithBraces + '/';
          const guidCollision = Object.values(writer.replica.objects).some(object =>
            object.objectGuid.toLowerCase() === guid)
            || Object.keys(sysvol.files).some(path => path.toLowerCase().startsWith(destinationPrefix.toLowerCase()));
          if (guidCollision) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'The generated GPO identifier already exists in the Directory or SYSVOL.'), changed: false };
          }
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const now = this.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const copiedAttributes: DirectoryObjectRecord['attributes'] = {
            displayName: stringValue(displayName),
            gPCFileSysPath: stringValue(domainPath),
            versionNumber: integerValue(0),
            gPCFunctionalityVersion: integerValue(2),
            flags: integerValue(sourceFlags)
          };
          for (const attribute of ['description', 'gPCUserExtensionNames', 'gPCMachineExtensionNames'] as const) {
            const values = source.attributes[attribute];
            if (values) copiedAttributes[attribute] = structuredClone(values);
          }
          const copied = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, now,
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, copiedAttributes,
            { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          const targetDescriptor = copied.securityDescriptorId
            ? writer.replica.securityDescriptors[copied.securityDescriptorId] : undefined;
          if (!targetDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The newly created GPO has no Security Descriptor.'), changed: false };
          }
          writer.replica.securityDescriptors[targetDescriptor.id] = {
            ...structuredClone(sourceDescriptor),
            id: targetDescriptor.id,
            revision: 1,
            sacl: canReadSacl() ? structuredClone(sourceDescriptor.sacl) : []
          };
          for (const [attribute, values] of Object.entries(copiedAttributes)) {
            const metadataKey = copied.id + ':' + attribute.toLowerCase();
            writer.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: copied.id,
              attributeName: attribute,
              version: 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: copied.usnChanged,
              localUsn: copied.usnChanged
            };
          }
          const copiedPaths: string[] = [];
          for (const file of copiedFiles) {
            const path = sourcePrefix.replace(sourceGuid, guidWithBraces) + file.relativePath;
            sysvol.files[path] = {
              path,
              contentBase64: file.contentBase64,
              version: file.version,
              modifiedAt: now
            };
            copiedPaths.push(path);
          }
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.copied', {
            sourceGpoObjectId: source.id,
            gpoObjectId: copied.id,
            sourceObjectGuid: source.objectGuid,
            objectGuid: copied.objectGuid,
            displayName,
            copiedSysvolPaths: copiedPaths,
            copiedLinkCount: 0,
            versionNumber: 0,
            flags: copied.attributes.flags?.[0]?.value ?? 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                sourceGpoObjectId: source.id,
                object: copied,
                copiedSysvolPaths: copiedPaths,
                copiedLinkCount: 0,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy Object could not be copied.');
      }
    }

    if (parsed.data.operation === 'gpo.delete') {
      const deleteArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== deleteArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: deleteArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO deletion requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[deleteArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const gpoParent = gpo.parentId ? writer.replica.objects[gpo.parentId] : undefined;
          const deleteObjectPermission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.Delete);
          const deleteChildPermission = gpoParent
            ? checkAccess(current, writer.replica, gpoParent, DirectoryAccessMask.DeleteChild,
              'f30e3bc2-9ff0-11d1-b603-0000f80367c1')
            : { granted: false };
          if (!deleteObjectPermission.granted && !deleteChildPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Deleting a GPO requires Delete on the Group Policy Container or Delete Child for groupPolicyContainer on its parent.',
              { deleteObject: deleteObjectPermission.result, deleteChild: deleteChildPermission.result }), changed: false };
          }
          const relatedLinks = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.targetObjectId === gpo.id);
          for (const link of relatedLinks) {
            const scope = writer.replica.objects[link.sourceObjectId];
            if (!scope || scope.lifecycle !== 'live') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A GPO link references a missing or deleted scope; deletion was aborted.'), changed: false };
            }
            const path = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
            const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty, undefined, path);
            if (!permission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Removing this GPO requires Write Property permission on gPLink at every linked scope.', {
                scopeObjectId: scope.id,
                accessCheck: permission.result
              }), changed: false };
            }
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const prefix = 'Policies/' + guidWithBraces + '/';
          const ownedPaths = Object.keys(sysvol.files).filter(path => path.toLowerCase().startsWith(prefix.toLowerCase()));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const link of relatedLinks) {
            delete writer.replica.linkedValues[link.id];
            allocator.value += 1;
          }
          const now = this.now();
          gpo.lifecycle = 'deleted';
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          for (const path of ownedPaths) delete sysvol.files[path];
          if (ownedPaths.length) sysvol.version += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.deleted', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            displayName: gpo.attributes.displayName?.find(value => value.type === 'string')?.value || gpo.rdnValue,
            removedLinkIds: relatedLinks.map(link => link.id),
            removedSysvolPaths: ownedPaths,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                removedLinkCount: relatedLinks.length,
                removedSysvolFileCount: ownedPaths.length,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be deleted.');
      }
    }

    if (parsed.data.operation === 'gpo.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO creation requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const displayName = createArguments.displayName.trim();
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const policies = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live' && object.rdnValue.toLowerCase() === 'policies'
            && !!object.parentId && writer.replica.objects[object.parentId]?.rdnValue.toLowerCase() === 'system');
          if (!policies) return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          const existing = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()));
          if (existing) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A Group Policy Object with this display name already exists.'), changed: false };
          const classGuid = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1';
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild, classGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, this.now(),
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, {
              displayName: stringValue(displayName),
              gPCFileSysPath: stringValue(domainPath),
              versionNumber: integerValue(0),
              gPCFunctionalityVersion: integerValue(2),
              flags: integerValue(0)
            }, { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          addDefaultGpoApplyAce(writer.replica, object);
          const relativePath = 'Policies/' + guidWithBraces + '/GPT.INI';
          sysvol.files[relativePath] = {
            path: relativePath,
            contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
            version: 0,
            modifiedAt: this.now()
          };
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.gpo.created', {
            gpoObjectId: object.id,
            objectGuid: object.objectGuid,
            displayName,
            sysvolPath: relativePath,
            versionNumber: 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: { object, sysvolFiles: [sysvol.files[relativePath]], sysvolReplicaVersion: sysvol.version },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be created.');
      }
    }

    if (parsed.data.operation === 'gpo.link.mutate') {
      const argumentsValue = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== argumentsValue.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: argumentsValue.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO link writes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[argumentsValue.scopeObjectId];
          const gpo = writer.replica.objects[argumentsValue.gpoObjectId];
          if (!scope || scope.lifecycle !== 'live' || !gpo || gpo.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The GPO or target scope does not exist on the active Domain Controller.'), changed: false };
          }
          if (scope.partitionId !== writer.replica.partitionId || gpo.partitionId !== writer.replica.partitionId) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO links must target objects in the same Domain Naming Context.'), changed: false };
          }
          const scopeClasses = scope.objectClasses.map(value => value.toLowerCase());
          if (!scopeClasses.includes('domaindns') && !scopeClasses.includes('organizationalunit')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'GPO links currently support Domain and OU scopes. AD Sites are not implemented yet.'), changed: false };
          }
          if (!gpo.objectClasses.some(value => value.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The target object is not a Group Policy Container.'), changed: false };
          }
          const gPLinkObjectTypePath = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
          if (!gPLinkObjectTypePath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The gPLink attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty,
            undefined, gPLinkObjectTypePath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the gPLink attribute of the target scope.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const links = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
            .sort((a, b) => (a.order || 1) - (b.order || 1));
          const existing = links.find(link => link.targetObjectId === gpo.id);
          const action = argumentsValue.action;
          if (action === 'link' && existing) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The GPO is already linked to this scope.'), changed: false };
          }
          if (action !== 'link' && !existing) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested GPO link does not exist.'), changed: false };
          }
          if (action === 'link' && links.length >= 4096) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'The target scope has reached the supported GPO link limit.'), changed: false };
          }
          const currentOrder = existing ? (existing.order || 1) : undefined;
          const requestedOrder = argumentsValue.order ?? (action === 'link' ? links.length + 1 : currentOrder || 1);
          const maximumOrder = action === 'link' ? links.length + 1 : links.length;
          if (requestedOrder < 1 || requestedOrder > maximumOrder) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The requested GPO link order is outside the valid range.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const originalOptions = existing?.options || 0;
          const originalOrders = new Map(links.map(link => [link.id, link.order || 1]));
          if (action === 'unlink') {
            delete writer.replica.linkedValues[existing!.id];
            allocator.value += 1;
            links.splice(links.findIndex(link => link.id === existing!.id), 1);
          } else if (action === 'link') {
            const flags = (argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0);
            addLinkedValue(writer.replica, writer.replica.partitionId, writer.replica.invocationId, allocator,
              scope.id, gpo.id, 'gpo-link', { order: requestedOrder, flags });
            const created = Object.values(writer.replica.linkedValues).find(link =>
              link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id)!;
            links.splice(requestedOrder - 1, 0, created);
          } else {
            const flags = ((argumentsValue.enabled ?? ((existing!.options || 0) & 1) === 0) ? 0 : 1)
              | ((argumentsValue.enforced ?? ((existing!.options || 0) & 2) !== 0) ? 2 : 0);
            existing!.options = flags;
            const oldIndex = links.findIndex(link => link.id === existing!.id);
            links.splice(oldIndex, 1);
            links.splice(requestedOrder - 1, 0, existing!);
          }
          for (let index = 0; index < links.length; index += 1) {
            const link = links[index];
            const order = index + 1;
            const flags = link.options || 0;
            const isNewLink = action === 'link' && link.targetObjectId === gpo.id;
            const optionsChanged = link.id === existing?.id && action === 'update' && originalOptions !== flags;
            const changed = !isNewLink && (originalOrders.get(link.id) !== order || optionsChanged);
            if (changed) {
              link.order = order;
              link.version += 1;
              link.originatingUsn = ++allocator.value;
            }
            // Options are encoded as bit 0 = disabled and bit 1 = enforced.
            link.options = flags;
          }
          writer.replica.highestCommittedUsn = Math.max(writer.replica.highestCommittedUsn, allocator.value);
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          const eventType = action === 'link' ? 'directory.gpo.linked'
            : action === 'unlink' ? 'directory.gpo.unlinked' : 'directory.gpo.link.updated';
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            scopeObjectId: scope.id,
            gpoObjectId: gpo.id,
            action,
            order: action === 'unlink' ? null : requestedOrder,
            options: action === 'unlink' ? null : (action === 'link'
              ? ((argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0))
              : (existing!.options || 0))
          }, writer.dc.id);
          const resultLink = Object.values(writer.replica.linkedValues).find(link =>
            link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id);
          return {
            value: {
              ok: true,
              result: { action, scopeObjectId: scope.id, gpoObjectId: gpo.id, link: resultLink || null },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO link mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.create') {
      const createArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, createArguments.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const objectClass = createArguments.objectClass;
          const classDefinition = DIRECTORY_CLASS_CATALOG[objectClass];
          const parent = writer.replica.objects[createArguments.parentObjectId];
          if (!parent || parent.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The parent Directory Object does not exist or is deleted.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, parent, DirectoryAccessMask.CreateChild, classDefinition.schemaIdGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission on the parent object.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          if (!classDefinition.systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected parent object is not an allowed superior for the ' + objectClass + ' object class.'), changed: false };
          }
          const rdnAttribute = classDefinition.rdnAttribute;
          const rdnValue = createArguments.rdnValue.trim();
          if (!rdnValue || Array.from(rdnValue).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The RDN value contains invalid control characters.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(createArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const classAttributeValidation = validateDirectoryClassAttributeChanges(objectClass, attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          const requiredAccount = objectClass === 'user' || objectClass === 'group' || objectClass === 'computer';
          if (Object.values(writer.replica.objects).some(object => object.lifecycle === 'live'
            && object.parentId === parent.id
            && object.rdnAttribute.toLowerCase() === rdnAttribute.toLowerCase()
            && object.rdnValue.toLowerCase() === rdnValue.toLowerCase())) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A child object with this RDN already exists.'), changed: false };
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, createArguments.partitionId, attributes);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };

          const classes = classDefinition.objectClasses;
          const systemAttributes = { ...attributes };
          systemAttributes.name = stringValue(rdnValue);
          systemAttributes[rdnAttribute.toLowerCase()] = stringValue(rdnValue);
          if (objectClass === 'user' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(512);
          if (objectClass === 'user' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(513);
          if (objectClass === 'computer' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(4096);
          if (objectClass === 'computer' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(515);
          if (objectClass === 'group' && !systemAttributes.groupType) systemAttributes.groupType = integerValue(-2147483646);
          if (objectClass === 'group') {
            const groupType = systemAttributes.groupType?.find(value => value.type === 'integer');
            if (groupType?.type !== 'integer' || !groupTypeInfoFromValue(groupType.value)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The groupType must define exactly one supported Global, Universal or Domain Local scope.'), changed: false };
            }
          } else if (systemAttributes.groupType) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'groupType can only be assigned to a Group object.'), changed: false };
          }
          if (objectClass !== 'user' && objectClass !== 'computer' && systemAttributes.primaryGroupID) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID is only valid on User and Computer objects.'), changed: false };
          }
          if (objectClass === 'user' || objectClass === 'computer') {
            const primaryGroupValue = systemAttributes.primaryGroupID?.find(value => value.type === 'integer');
            const defaultPrimaryGroupRid = objectClass === 'user' ? 513 : 515;
            if (authContext && primaryGroupValue?.type === 'integer'
              && primaryGroupValue.value !== defaultPrimaryGroupRid) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated object creation currently supports only the default primary group.'), changed: false };
            }
            const primaryGroup = primaryGroupValue?.type === 'integer'
              ? findPrimaryGroupByRid(writer.replica, writer.domain.domainSid, primaryGroupValue.value)
              : null;
            const primaryGroupType = primaryGroup ? groupTypeInfo(primaryGroup) : null;
            if (!primaryGroup || !primaryGroupType || primaryGroupType.scope !== 'global' || !primaryGroupType.securityEnabled) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID must reference an existing security-enabled Global Group in this Domain.'), changed: false };
            }
          }

          let objectSid: string | undefined;
          if (requiredAccount) {
            const rid = writer.domain.ridAllocation.nextRid;
            if (rid > (writer.domain.ridAllocation.poolEnd || 0xffffffff)) {
              return { value: failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID allocation pool is exhausted.'), changed: false };
            }
            objectSid = writer.domain.domainSid + '-' + rid;
            writer.domain.ridAllocation.nextRid = rid + 1;
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(
            writer.replica,
            createArguments.partitionId,
            writer.domain.domainSid,
            this.now(),
            allocator,
            classDefinition.objectClasses,
            rdnAttribute,
            rdnValue,
            parent,
            systemAttributes,
            {
              ...(objectSid ? { objectSid } : {}),
              ...(authContext?.principalSid ? {
                ownerSid: authContext.tokenSids.some(sid => sid.toUpperCase() === (writer.domain.domainSid + '-512').toUpperCase())
                  ? writer.domain.domainSid + '-512'
                  : authContext.principalSid
              } : {}),
              ...(authContext?.principalObjectId && writer.replica.objects[authContext.principalObjectId]
                ? {
                  groupSid: writer.domain.domainSid + '-' + (primaryGroupIdOf(writer.replica.objects[authContext.principalObjectId]) ?? 512)
                }
                : {})
            }
          );
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.created', {
            objectId: object.id,
            partitionId: object.partitionId,
            objectClass,
            distinguishedName: object.distinguishedName
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, writer.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be created.');
      }
    }

    if (parsed.data.operation === 'object.update') {
      const updateArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[updateArguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          const object = located.object;
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          if (object.lifecycle !== 'live' || object.namingContextRoot) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Deleted objects and Naming Context roots cannot be updated through object.update.'), changed: false };
          }
          const attributesResult = normalizeWritableAttributes(updateArguments.attributes);
          if (!attributesResult.ok) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', attributesResult.message), changed: false };
          const attributes = attributesResult.attributes;
          const structuralClass = getStructuralDirectoryClass(object);
          if (!structuralClass) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Updates for this Directory Object class are not implemented by the current Schema Catalog.'), changed: false };
          }
          const classAttributeValidation = validateDirectoryClassAttributeChanges(structuralClass, attributes, object.attributes);
          if (!classAttributeValidation.ok) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', classAttributeValidation.message), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'primaryGroupID')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Use object.primary-group.set to change primaryGroupID so the referenced Group is validated.'), changed: false };
          }
          if (Object.prototype.hasOwnProperty.call(attributes, 'groupType')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Changing group scope is not supported by object.update; create a Group with its intended scope.'), changed: false };
          }
          for (const attributeName of Object.keys(attributes)) {
            const attributePermission = checkAccess(
              current,
              located.replica,
              object,
              DirectoryAccessMask.WriteProperty,
              undefined,
              getDirectoryAttributeObjectTypePath(object, attributeName)
            );
            if (!attributePermission.granted) {
              return { value: failure(
                'DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on attribute ' + attributeName + '.',
                { attributeName, accessCheck: attributePermission.result }
              ), changed: false };
            }
          }
          const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, attributes, object.id);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const [attributeName, values] of Object.entries(attributes)) {
            const key = attributeName.toLowerCase();
            const existing = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
            if (!values.length) {
              if (existing) delete object.attributes[existing];
            } else {
              object.attributes[attributeName] = structuredClone(values);
            }
            const metadataKey = object.id + ':' + key;
            const previous = located.replica.attributeReplicationMetadata[metadataKey];
            const usn = ++allocator.value;
            located.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: object.id,
              attributeName,
              version: (previous?.version || 0) + 1,
              originatingChangeTime: this.now(),
              originatingInvocationId: located.replica.invocationId,
              originatingUsn: usn,
              localUsn: usn
            };
          }
          object.modifiedAt = this.now();
          object.usnChanged = allocator.value;
          located.replica.highestCommittedUsn = allocator.value;
          located.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.updated', {
            objectId: object.id,
            partitionId: object.partitionId,
            attributes: Object.keys(attributes)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, located.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be updated.');
      }
    }

    if (parsed.data.operation === 'group.member.add' || parsed.data.operation === 'group.member.remove') {
      const membershipRequest = parsed.data;
      const membershipArguments = membershipRequest.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== membershipArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: membershipArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.groupId]);
          const group = groupReplica?.objects[membershipArguments.groupId];
          if (!groupReplica || !group) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group does not exist.'), changed: false };
          const memberReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[membershipArguments.memberId]);
          const member = memberReplica?.objects[membershipArguments.memberId];
          if (!memberReplica || !member) return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group member does not exist.'), changed: false };
          if (groupReplica.id !== memberReplica.id || group.partitionId !== member.partitionId) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Cross-Naming-Context and cross-Domain group membership is not supported in Directory Engine v1.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The source object must be a live Group.'), changed: false };
          }
          if (member.lifecycle !== 'live') return { value: failure('DIRECTORY_NOT_FOUND', 'A deleted Directory Object cannot be added to or removed from a Group.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, groupReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== groupReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const membershipPermission = checkAccess(current, groupReplica, group, DirectoryAccessMask.WriteProperty);
          if (!membershipPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the Group.', membershipPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const parentGroupType = groupTypeInfo(group);
          if (!parentGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The Group has an invalid or unsupported groupType.'), changed: false };
          const memberIsGroup = member.objectClasses.includes('group');
          const memberIsUserOrComputer = isUserOrComputer(member);
          if (member.objectClasses.includes('foreignSecurityPrincipal')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Foreign Security Principal membership requires Trust and SID resolution, which are not implemented yet.'), changed: false };
          }
          if (!memberIsGroup && !memberIsUserOrComputer) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Group can contain only User, Computer or Group security principals in this phase.'), changed: false };
          }
          if (memberIsGroup) {
            const memberGroupType = groupTypeInfo(member);
            if (!memberGroupType) return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group has an invalid or unsupported groupType.'), changed: false };
            if (!groupScopeAllowsMember(parentGroupType.scope, memberGroupType.scope)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The member Group scope is not permitted by the target Group scope.'), changed: false };
            }
          }
          const existingLink = Object.values(groupReplica.linkedValues).find(link =>
            link.kind === 'member' && link.sourceObjectId === group.id && link.targetObjectId === member.id
          );
          if (membershipRequest.operation === 'group.member.add') {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already a member through primaryGroupID; a duplicate member link is not created.'), changed: false };
            }
            if (existingLink) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The object is already present in the Group member link.'), changed: false };
            if (memberIsGroup && wouldCreateGroupCycle(groupReplica, group.id, member.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Adding this nested Group would create a membership cycle or exceed the maximum nesting depth.'), changed: false };
            }
            const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
              .filter(replica => replica.domainControllerId === writer.dc.id)
              .map(replica => replica.highestCommittedUsn)) };
            addLinkedValue(groupReplica, groupReplica.partitionId, groupReplica.invocationId, allocator, group.id, member.id, 'member');
            synchronizeDirectoryUsn(current, writer.dc.id, allocator);
            current.runtimeState.directoryRevision += 1;
            current.metadata.runtimeRevision += 1;
            const link = Object.values(groupReplica.linkedValues).find(candidate =>
              candidate.kind === 'member' && candidate.sourceObjectId === group.id && candidate.targetObjectId === member.id
            )!;
            appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.added', {
              groupId: group.id, memberId: member.id, linkedValueId: link.id
            }, writer.dc.id);
            return {
              value: { ok: true, result: { groupId: group.id, memberId: member.id, linkedValueId: link.id }, directoryRevision: current.runtimeState.directoryRevision },
              changed: true
            };
          }
          if (!existingLink) {
            if (isPrimaryGroupMember(group, member, writer.domain.domainSid)) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The member belongs to this Group through primaryGroupID. Change its primary Group before removing that membership.'), changed: false };
            }
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested member link does not exist.'), changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          delete groupReplica.linkedValues[existingLink.id];
          allocator.value += 1;
          groupReplica.highestCommittedUsn = allocator.value;
          groupReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.group.member.removed', {
            groupId: group.id, memberId: member.id, linkedValueId: existingLink.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: { groupId: group.id, memberId: member.id, removedLinkedValueId: existingLink.id }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group membership change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.primary-group.set') {
      const primaryGroupArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== primaryGroupArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: primaryGroupArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const objectReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.objectId]);
          const object = objectReplica?.objects[primaryGroupArguments.objectId];
          if (!objectReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target User or Computer does not exist.'), changed: false };
          }
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          const groupReplica = Object.values(current.runtimeState.directoryReplicas).find(replica => !!replica.objects[primaryGroupArguments.groupId]);
          const group = groupReplica?.objects[primaryGroupArguments.groupId];
          if (!groupReplica || !group || groupReplica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The primary Group must exist in the same Domain Naming Context.'), changed: false };
          }
          if (!isUserOrComputer(object)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID can only be assigned to a User or Computer object.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The primary Group must be a live Group object.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, objectReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== objectReplica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const primaryGroupPermission = checkAccess(current, objectReplica, object, DirectoryAccessMask.WriteProperty);
          if (!primaryGroupPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the User or Computer.', primaryGroupPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const groupType = groupTypeInfo(group);
          const groupRid = groupRidForDomain(group, writer.domain.domainSid);
          if (!groupType || groupType.scope !== 'global' || !groupType.securityEnabled || groupRid == null) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A primary Group must be a security-enabled Global Group in the same Domain.'), changed: false };
          }
          const previousPrimaryGroupId = primaryGroupIdOf(object);
          if (previousPrimaryGroupId === groupRid) {
            return { value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          object.attributes.primaryGroupID = integerValue(groupRid);
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          const metadataKey = object.id + ':primarygroupid';
          const previous = objectReplica.attributeReplicationMetadata[metadataKey];
          objectReplica.attributeReplicationMetadata[metadataKey] = {
            objectId: object.id,
            attributeName: 'primaryGroupID',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: this.now(),
            originatingInvocationId: objectReplica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          objectReplica.highestCommittedUsn = allocator.value;
          objectReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.object.primary-group.changed', {
            objectId: object.id, previousPrimaryGroupId, primaryGroupId: groupRid, groupId: group.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The primary Group change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'security-descriptor.ace.add'
      || parsed.data.operation === 'security-descriptor.ace.remove'
      || parsed.data.operation === 'security-descriptor.control-flags.set'
      || parsed.data.operation === 'security-descriptor.owner.take') {
      const aclRequest = parsed.data;
      const objectId = aclRequest.arguments.objectId;
      const expectedRevision = aclRequest.arguments.expectedRevision;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const replica = Object.values(current.runtimeState.directoryReplicas)
            .find(candidate => !!candidate.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== replica.id) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The calling Domain Controller does not own the selected Directory Replica.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? replica.securityDescriptors[object.securityDescriptorId]
            : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.'), changed: false };
          const takingOwnership = aclRequest.operation === 'security-descriptor.owner.take';
          // This operation deliberately has no target SID parameter. WinLab
          // does not model owner-enabled group attributes or restore privilege.
          if (takingOwnership && !authContext) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
          }
          const aclPermission = checkAccess(current, replica, object,
            takingOwnership ? DirectoryAccessMask.WriteOwner : DirectoryAccessMask.WriteDacl);
          if (!aclPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              takingOwnership ? 'The authenticated principal lacks WRITE_OWNER permission on this object.'
                : 'The authenticated principal lacks WRITE_DAC permission on this object.',
              aclPermission.result as unknown as Record<string, unknown>), changed: false };
          }

          let eventType: string;
          let eventPayload: Record<string, unknown>;
          if (aclRequest.operation === 'security-descriptor.owner.take') {
            if (!authContext || !authContext.principalSid) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
            }
            const previousOwnerSid = descriptor.ownerSid;
            const ownerSid = authContext.principalSid;
            if (previousOwnerSid?.toUpperCase() === ownerSid.toUpperCase()) {
              return { value: { ok: true, result: canReadDescriptor(current, replica, object)
                ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true },
                directoryRevision: current.runtimeState.directoryRevision }, changed: false };
            }
            descriptor.ownerSid = ownerSid;
            eventType = 'directory.security-descriptor.owner.changed';
            eventPayload = { objectId, previousOwnerSid: previousOwnerSid || null, ownerSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.add') {
            const args = aclRequest.arguments;
            if (args.section === 'dacl' && args.ace.aceType === 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Audit ACEs belong in the SACL, not the DACL.'), changed: false };
            }
            if (args.section === 'sacl' && args.ace.aceType !== 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The SACL accepts audit ACEs only.'), changed: false };
            }
            if (args.section === 'sacl' && !descriptor.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT must be enabled before adding an audit ACE.'), changed: false };
            }
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const index = args.index ?? entries.length;
            if (index > entries.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The ACE insertion index is outside the explicit ACL.'), changed: false };
            }
            entries.splice(index, 0, args.ace);
            eventType = 'directory.security-descriptor.ace.added';
            eventPayload = { objectId, section: args.section, index, aceType: args.ace.aceType, trusteeSid: args.ace.trusteeSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.remove') {
            const args = aclRequest.arguments;
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const ace = entries[args.index];
            if (!ace) return { value: failure('DIRECTORY_NOT_FOUND', 'The requested explicit ACE index does not exist.'), changed: false };
            if (ace.inherited) return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Inherited ACEs are projections and cannot be removed from the persisted Security Descriptor.'), changed: false };
            entries.splice(args.index, 1);
            eventType = 'directory.security-descriptor.ace.removed';
            eventPayload = { objectId, section: args.section, index: args.index, aceType: ace.aceType, trusteeSid: ace.trusteeSid };
          } else {
            const args = aclRequest.arguments;
            const saclFlagsChanged = ['SACL_PRESENT', 'SACL_PROTECTED'].some(flag =>
              args.controlFlags.includes(flag as typeof args.controlFlags[number]) !== descriptor.controlFlags.includes(flag));
            if (saclFlagsChanged && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Changing SACL control flags requires SeSecurityPrivilege.'), changed: false };
            }
            if (!args.controlFlags.includes('DACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'DACL_PRESENT is required; a null DACL is not supported.'), changed: false };
            }
            if (args.controlFlags.includes('SACL_PROTECTED') && !args.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PROTECTED requires SACL_PRESENT.'), changed: false };
            }
            if (!args.controlFlags.includes('SACL_PRESENT') && descriptor.sacl.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT cannot be removed while explicit audit ACEs remain.'), changed: false };
            }
            descriptor.controlFlags = [...args.controlFlags];
            eventType = 'directory.security-descriptor.control-flags.updated';
            eventPayload = { objectId, controlFlags: [...args.controlFlags] };
          }

          descriptor.revision += 1;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(candidate => candidate.domainControllerId === writer.dc.id)
            .map(candidate => candidate.highestCommittedUsn)) };
          object.modifiedAt = this.now();
          object.usnChanged = ++allocator.value;
          replica.highestCommittedUsn = allocator.value;
          replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), eventType, {
            ...eventPayload,
            securityDescriptorId: descriptor.id,
            securityDescriptorRevision: descriptor.revision
          }, writer.dc.id);
          return {
            value: { ok: true, result: canReadDescriptor(current, replica, object)
              ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Security Descriptor change could not be persisted.');
      }
    }

    if (parsed.data.operation === 'object.rename'
      || parsed.data.operation === 'object.move'
      || parsed.data.operation === 'object.delete'
      || parsed.data.operation === 'object.restore') {
      const mutation = parsed.data;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const expectedRevision = mutation.arguments.expectedRevision;
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const located = Object.values(current.runtimeState.directoryReplicas)
            .map(replica => ({ replica, object: replica.objects[mutation.arguments.objectId] }))
            .find(item => !!item.object);
          if (!located || !located.object) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const object = located.object;
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, located.replica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          if (writer.replica.id !== located.replica.id) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The caller DC does not own the selected Directory Replica.'), changed: false };
          if (object.namingContextRoot || isProtectedDirectoryObject(object) || isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The selected Directory Object is protected from this operation.'), changed: false };
          }
          const replica = located.replica;
          const subtree = collectDirectorySubtree(replica, object.id);
          const subtreeIds = new Set(subtree.map(item => item.id));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(item => item.domainControllerId === writer.dc.id)
            .map(item => item.highestCommittedUsn)) };
          const now = this.now();
          const structuralClass = getStructuralDirectoryClass(object);
          const objectClassGuid = structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;

          if (mutation.operation === 'object.rename') {
            const permissionParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deletePermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const createPermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!deletePermission.granted || !createPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Renaming requires Delete Child and Create Child permissions on the parent object.'), changed: false };
            }
            const rdnValue = mutation.arguments.rdnValue.trim();
            if (!rdnValue || hasInvalidRdnControlCharacters(rdnValue)) {
              return { value: failure('DIRECTORY_INVALID_DN', 'The new RDN contains invalid control characters.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(rdnValue)
              + (object.parentId ? ',' + replica.objects[object.parentId].distinguishedName : '');
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The new distinguished name is already in use.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            updateDirectorySubtreeDns(replica, subtree, object, parent, rdnValue, allocator, now);
          } else if (mutation.operation === 'object.move') {
            const oldParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const oldParentPermission = oldParent ? checkAccess(current, replica, oldParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const parent = replica.objects[mutation.arguments.newParentId];
            const newParentPermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!oldParentPermission.granted || !newParentPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Moving an object requires Delete Child on its current parent and Create Child on its destination.'), changed: false };
            }
            if (!parent || parent.lifecycle !== 'live' || !isDirectoryContainer(parent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination must be a live container in the same Naming Context.'), changed: false };
            }
            if (!structuralClass) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Move is not implemented for this Directory Object class.'), changed: false };
            }
            if (!DIRECTORY_CLASS_CATALOG[structuralClass].systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The destination is not an allowed superior for the ' + structuralClass + ' object class.'), changed: false };
            }
            if (subtreeIds.has(parent.id)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A Directory Object cannot be moved into its own subtree.'), changed: false };
            }
            const newDn = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue) + ',' + parent.distinguishedName;
            if (directoryDnConflict(replica, newDn, subtreeIds)) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The destination already contains an object with this distinguished name.'), changed: false };
            }
            updateDirectorySubtreeDns(replica, subtree, object, parent, null, allocator, now);
          } else if (mutation.operation === 'object.delete') {
            const parent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deleteChild = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const deleteObject = checkAccess(current, replica, object, DirectoryAccessMask.Delete);
            if (!deleteChild.granted && !deleteObject.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Deleting an object requires Delete Child on its parent or Delete permission on the object.'), changed: false };
            }
            if (subtree.length > 1) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'A container with live child objects cannot be tombstoned until its children are moved or deleted.'), changed: false };
            }
            for (const [linkId, link] of Object.entries(replica.linkedValues)) {
              if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
                delete replica.linkedValues[linkId];
                allocator.value += 1;
              }
            }
            object.lifecycle = 'deleted';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          } else {
            if (object.lifecycle !== 'deleted') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Only a tombstoned Directory Object can be restored.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : null;
            const restorePermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!restorePermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Restoring an object requires Create Child permission on its original parent.'), changed: false };
            }
            if (object.parentId && (!parent || parent.lifecycle !== 'live')) {
              return { value: failure('DIRECTORY_NOT_FOUND', 'The original parent container is no longer available.'), changed: false };
            }
            if (directoryDnConflict(replica, object.distinguishedName, new Set([object.id]))) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The original distinguished name has been reused.'), changed: false };
            }
            const uniqueError = validateUniqueDirectoryAttributes(current, object.partitionId, object.attributes, object.id);
            if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
            object.lifecycle = 'live';
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          }
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.object.' + mutation.operation.split('.')[1], {
            objectId: object.id,
            partitionId: object.partitionId,
            distinguishedName: object.distinguishedName,
            affectedObjectIds: subtree.map(item => item.id)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object mutation could not be persisted.');
      }
    }

    if (parsed.data.operation === 'dc.dns.register') {
      const args = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current =>
          registerDirectoryDns(current, callerMachineId, runtimeId, args.domainControllerId,
            args.expectedRevision, this.now(), correlationId));
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'Directory DNS registration failed.');
      }
    }

    if (parsed.data.operation === 'dc.activate') {
      const activationArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const dc = current.runtimeState.domainControllers[activationArguments.domainControllerId];
          if (!dc) return { value: failure('DIRECTORY_DC_NOT_FOUND', 'The selected Domain Controller does not exist.'), changed: false };
          if (dc.machineId !== callerMachineId) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Only the Domain Controller Machine can activate its own NTDS Service.'), changed: false };
          const facts = current.runtimeState.machineCapabilities[callerMachineId];
          if (!facts || facts.runtimeId !== runtimeId) return { value: failure('DIRECTORY_RUNTIME_MISMATCH', 'The latest Machine Capability Snapshot belongs to another Runtime.'), changed: false };
          if (!facts.installedRoles.includes('AD-Domain-Services')) return { value: failure('DIRECTORY_ADDS_ROLE_NOT_INSTALLED', 'The Active Directory Domain Services role is no longer installed.'), changed: false };
          if (current.runtimeState.machines[callerMachineId]?.powerState !== 'running') return { value: failure('DIRECTORY_MACHINE_NOT_READY', 'The Domain Controller Machine must remain powered on during activation.'), changed: false };
          if (facts.windowsServices.NTDS !== 'running') return { value: failure('DIRECTORY_NTDS_NOT_RUNNING', 'The Runtime has not reported the NTDS Service as running.'), changed: false };
          if (dc.promotionState === 'active' && dc.ntdsServiceState === 'running') {
            return { value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          dc.promotionState = 'active';
          dc.ntdsServiceState = 'running';
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.dc.activated', {
            domainControllerId: dc.id,
            machineId: callerMachineId
          }, dc.id);
          return {
            value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Domain Controller activation could not be persisted.');
      }
    }

    try {
      const lab = await this.repository.getLab(labId);
      if (!lab.blueprint.machines[callerMachineId]) return failure('DIRECTORY_MACHINE_NOT_FOUND', 'The caller Machine does not exist in this Lab.');
      if (authContext && !isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
      }
      const request = parsed.data;
      switch (request.operation) {
        case 'forest.get': {
          const forestId = request.arguments.forestId || Object.keys(lab.runtimeState.forests)[0];
          const forest = forestId ? lab.runtimeState.forests[forestId] : undefined;
          return forest
            ? { ok: true, result: forest, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Forest was found in this Lab.');
        }
        case 'domain.get': {
          const domainId = request.arguments.domainId || Object.keys(lab.runtimeState.domains)[0];
          const domain = domainId ? lab.runtimeState.domains[domainId] : undefined;
          return domain
            ? { ok: true, result: domain, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Domain was found in this Lab.');
        }
        case 'partition.list': {
          const partitions = Object.values(lab.runtimeState.directoryPartitions)
            .filter(partition => !request.arguments.forestId || partition.forestId === request.arguments.forestId);
          return { ok: true, result: partitions, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'dc.list': {
          const domainControllers = Object.values(lab.runtimeState.domainControllers)
            .filter(dc => !request.arguments.domainId || dc.domainId === request.arguments.domainId);
          return { ok: true, result: domainControllers, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'replica.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            .map(replica => ({
              id: replica.id,
              partitionId: replica.partitionId,
              domainControllerId: replica.domainControllerId,
              mode: replica.mode,
              objectCount: Object.keys(replica.objects).length,
              revision: replica.revision,
              highestCommittedUsn: replica.highestCommittedUsn
            }));
          return { ok: true, result: replicas, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'gpo.gpt.read': {
          const args = request.arguments;
          const callerDc = Object.values(lab.runtimeState.domainControllers).find(candidate =>
            candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
          if (!callerDc) return failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy reads require an active Domain Controller Runtime.');
          const callerDomain = lab.runtimeState.domains[callerDc.domainId];
          if (!callerDomain) return failure('DIRECTORY_PARTITION_NOT_FOUND', 'The caller Domain Controller has no active Domain.');
          const reader = findDirectoryReader(lab, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!reader.ok) return { ok: false, error: reader.error };
          const gpo = reader.replica.objects[args.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist on the active Domain Controller.');
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; Group Policy protocol processing must deny this GPO.');
          }
          const visible = projectReadableObject(lab, reader.replica, gpo);
          if (!visible) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires Read access to the Group Policy Container.');
          }
          const visibleVersion = visible.attributes.versionNumber?.find(value => value.type === 'integer');
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const gpcVersion = versionAttribute?.value;
          if (!visibleVersion || typeof gpcVersion !== 'number' || !Number.isInteger(gpcVersion)
            || gpcVersion < 0 || gpcVersion > 0xffffffff || visibleVersion.value !== gpcVersion) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires permission to read the GPC versionNumber attribute.');
          }
          const sysvol = lab.runtimeState.sysvolReplicas[reader.dc.id];
          if (!sysvol) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The active Domain Controller has no SYSVOL Replica.');
          const guid = gpo.objectGuid.toUpperCase();
          const prefix = 'Policies/{' + guid + '}/';
          const gptIniPath = prefix + 'GPT.INI';
          const gptIniFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === gptIniPath.toLowerCase());
          if (gptIniFiles.length !== 1 || gptIniFiles[0].contentRef || typeof gptIniFiles[0].contentBase64 !== 'string') {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO GPT.INI file is missing, duplicated or unavailable for reading.');
          }
          const gptIniContent = decodeBase64Utf8(gptIniFiles[0].contentBase64);
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          const gptIniVersion = iniMatch ? Number(iniMatch[1]) : NaN;
          if (!Number.isSafeInteger(gptIniVersion) || gptIniVersion !== gpcVersion || gptIniFiles[0].version !== gpcVersion) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy data cannot be read safely.');
          }
          const policyPath = prefix + (args.category === 'user' ? 'User' : 'Machine') + '/Registry.pol';
          const policyFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === policyPath.toLowerCase());
          if (policyFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate Registry.pol paths with different casing.');
          }
          const policyFile = policyFiles[0];
          if (policyFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The Registry.pol content is stored in an external content reference that this Host cannot materialize.');
          }
          if (policyFile) {
            const policyBytes = typeof policyFile.contentBase64 === 'string'
              ? decodeBase64Bytes(policyFile.contentBase64) : null;
            if (!policyBytes) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol content is missing or is not canonical Base64.');
            }
            if (!isValidRegistryPolicyFile(policyBytes)) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol file does not conform to the MS-GPREG version 1 message syntax.');
            }
          }
          const policyEntries = policyFile && typeof policyFile.contentBase64 === 'string'
            ? decodeRegistryPolicyBase64(policyFile.contentBase64) : [];
          const securityTemplatePath = prefix + 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
          const securityTemplateFiles = args.category === 'computer'
            ? Object.values(sysvol.files).filter(file => file.path.toLowerCase() === securityTemplatePath.toLowerCase()) : [];
          if (securityTemplateFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate GptTmpl.inf paths with different casing.');
          }
          const securityTemplateFile = securityTemplateFiles[0];
          if (securityTemplateFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The GptTmpl.inf content is stored in an external content reference that this Host cannot materialize.');
          }
          const securityTemplateEntries = securityTemplateFile
            ? typeof securityTemplateFile.contentBase64 === 'string'
              ? decodeSecurityTemplateBase64(securityTemplateFile.contentBase64)
              : (() => { throw new Error('GptTmpl.inf content is missing or is not canonical Base64.'); })()
            : [];
          return {
            ok: true,
            result: {
              object: visible,
              domainControllerId: reader.dc.id,
              category: args.category,
              path: policyFile?.path || policyPath,
              exists: !!policyFile,
              contentBase64: policyFile?.contentBase64 ?? null,
              policyEntries,
              securityTemplatePath: securityTemplateFile?.path || securityTemplatePath,
              securityTemplateExists: !!securityTemplateFile,
              securityTemplateEntries,
              securityTemplateFileVersion: securityTemplateFile?.version ?? null,
              fileVersion: policyFile?.version ?? null,
              modifiedAt: policyFile?.modifiedAt ?? null,
              gpcVersion,
              gptIniVersion,
              gptIniPath,
              sysvolReplicaVersion: sysvol.version
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.process': {
          const args = request.arguments;
          // Reuse the authoritative target-token, scope, inheritance and ACL evaluation.
          const effective = await this.execute(labId, callerMachineId, runtimeId, 'gpo.effective', {
            targetObjectId: args.targetObjectId,
            category: args.category,
            domainControllerId: args.domainControllerId
          }, correlationId + ':effective', authContext);
          if (!effective.ok) return effective;
          const effectiveResult = effective.result as {
            targetObjectId: string;
            targetDomainControllerId: string;
            category: 'user' | 'computer';
            scopeChain: Array<{ objectId: string }>;
            appliedGpos: Array<{ gpoObject: DirectoryObjectRecord; applicationOrder: number; scopeObjectId: string; linkOrder: number; enforced: boolean }>;
            ignoredGpos: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }>;
          };
          const policySources: Array<{
            gpoObjectId: string;
            displayName: string;
            applicationOrder: number;
            enforced: boolean;
            scopeOrder: number;
            linkOrder: number;
            entries: ReturnType<typeof decodeRegistryPolicyBase64>;
            securityEntries: ReturnType<typeof decodeSecurityTemplateBase64>;
          }> = [];
          for (const applied of effectiveResult.appliedGpos) {
            const read = await this.execute(labId, callerMachineId, runtimeId, 'gpo.gpt.read', {
              gpoObjectId: applied.gpoObject.id,
              category: args.category
            }, correlationId + ':gpt:' + applied.gpoObject.id);
            if (!read.ok) return read;
            const gpt = read.result as {
              exists: boolean; contentBase64: string | null; domainControllerId: string;
              securityTemplateEntries?: ReturnType<typeof decodeSecurityTemplateBase64>;
            };
            if (gpt.domainControllerId !== effectiveResult.targetDomainControllerId) {
              return failure('DIRECTORY_REPLICA_UNAVAILABLE',
                'The GPO scope result and SYSVOL policy data were read from different Domain Controller replicas.');
            }
            const displayName = applied.gpoObject.attributes.displayName?.find(value => value.type === 'string')?.value
              || applied.gpoObject.objectGuid;
            policySources.push({
              gpoObjectId: applied.gpoObject.id,
              displayName,
              applicationOrder: applied.applicationOrder,
              enforced: applied.enforced,
              scopeOrder: effectiveResult.scopeChain.findIndex(scope => scope.objectId === applied.scopeObjectId),
              linkOrder: applied.linkOrder,
              entries: gpt.exists && gpt.contentBase64 ? decodeRegistryPolicyBase64(gpt.contentBase64) : [],
              securityEntries: gpt.securityTemplateEntries || []
            });
          }
          const merged = mergeRegistryPolicyEntries(policySources);
          const resultantSecurityTemplate = mergeSecurityTemplateEntries(policySources.map(source => ({
            gpoObjectId: source.gpoObjectId, displayName: source.displayName,
            applicationOrder: source.applicationOrder, enforced: source.enforced,
            scopeOrder: source.scopeOrder, linkOrder: source.linkOrder,
            entries: source.securityEntries
          })));
          return {
            ok: true,
            result: {
              targetObjectId: effectiveResult.targetObjectId,
              targetDomainControllerId: effectiveResult.targetDomainControllerId,
              category: effectiveResult.category,
              appliedGpos: policySources.map(({ entries, securityEntries, ...source }) => ({
                ...source,
                registryPolicyEntryCount: entries.length
              })),
              ignoredGpos: effectiveResult.ignoredGpos,
              resultantPolicy: merged.values,
              resultantSecurityTemplate,
              deletedValues: merged.deletedValues,
              unsupportedDirectives: merged.unsupportedDirectives
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.effective': {
          const target = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId
              || replica.domainControllerId === request.arguments.domainControllerId)
            .flatMap(replica => Object.values(replica.objects).map(object => ({ replica, object })))
            .find(entry => entry.object.id === request.arguments.targetObjectId);
          if (!target || target.object.lifecycle !== 'live') {
            return failure('DIRECTORY_NOT_FOUND', 'The Group Policy target object does not exist.');
          }
          const targetClasses = target.object.objectClasses.map(name => name.toLowerCase());
          const isComputer = targetClasses.includes('computer');
          const isUser = targetClasses.includes('user') && !isComputer;
          if ((request.arguments.category === 'computer' && !isComputer)
            || (request.arguments.category === 'user' && !isUser)) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The requested policy category does not match the target object class.');
          }
          if (lab.runtimeState.directoryPartitions[target.replica.partitionId]?.kind !== 'domain') {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'Group Policy scope resolution is currently supported for domain naming contexts only.');
          }
          const scopes: typeof target.object[] = [];
          const visited = new Set<string>([target.object.id]);
          let parentId = target.object.parentId;
          while (parentId) {
            if (visited.has(parentId)) return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain contains a cycle.');
            visited.add(parentId);
            const parent = target.replica.objects[parentId];
            if (!parent || parent.lifecycle !== 'live') return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain references a missing or deleted object.');
            const parentClasses = parent.objectClasses.map(name => name.toLowerCase());
            if (parentClasses.includes('domaindns') || parentClasses.includes('organizationalunit')) {
              scopes.push(parent);
            }
            parentId = parent.parentId;
            if (visited.size > 257) return failure('DIRECTORY_NOT_SUPPORTED',
              'The Group Policy target parent chain exceeds the supported depth limit.');
          }
          scopes.reverse();
          if (!scopes.some(scope => scope.objectClasses.some(name => name.toLowerCase() === 'domaindns'))) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target is not beneath a Domain scope.');
          }
          const targetDomain = Object.values(lab.runtimeState.domains)
            .find(domain => domain.namingContextPartitionId === target.replica.partitionId);
          if (!targetDomain || !target.object.objectSid) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target must have a valid domain SID and objectSid.');
          }
          // Build the target principal's security token from this DC replica,
          // never from the administrator who happens to be querying GPMC.
          const targetTokenSids = new Set<string>([
            'S-1-1-0',       // Everyone
            'S-1-5-11'       // Authenticated Users
          ]);
          targetTokenSids.add(target.object.objectSid.toUpperCase());
          if (request.arguments.category === 'user') targetTokenSids.add('S-1-5-4'); // Interactive
          const targetMemberships = listObjectMemberOfGroups(
            target.replica, target.object, targetDomain.domainSid, true);
          for (const membership of targetMemberships) {
            const groupType = groupTypeInfo(membership.group);
            if (groupType?.securityEnabled && membership.group.objectSid) {
              targetTokenSids.add(membership.group.objectSid.toUpperCase());
            }
          }
          // Primary-group membership is not represented by a member link.
          // Resolve it explicitly so computer accounts include Domain Computers
          // and users include their configured primary security group.
          const targetPrimaryGroupRid = primaryGroupIdOf(target.object);
          if (targetPrimaryGroupRid != null) {
            const primaryGroup = findPrimaryGroupByRid(
              target.replica, targetDomain.domainSid, targetPrimaryGroupRid);
            // primaryGroupID is validated on write to reference a
            // security-enabled Global Group, so its SID belongs in the token.
            if (primaryGroup?.objectSid) {
              targetTokenSids.add(primaryGroup.objectSid.toUpperCase());
            }
          }
          const targetToken = [...targetTokenSids].sort();
          const effective: Array<{
            gpoObject: DirectoryObjectRecord;
            scopeObject: DirectoryObjectRecord;
            linkOrder: number;
            linkOptions: number;
            enforced: boolean;
            precedence: number;
          }> = [];
          const ignored: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }> = [];
          for (const scope of scopes) {
            const options = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
            if (typeof options !== 'number' || !Number.isInteger(options) || options < 0 || options > 0xffffffff) {
              return failure('DIRECTORY_SCHEMA_VIOLATION',
                'A Group Policy scope has an invalid gPOptions attribute.');
            }
            if ((options & 1) !== 0) {
              const blockedLinks = effective.filter(entry => !entry.enforced);
              for (const entry of blockedLinks) {
                ignored.push({
                  gpoObjectId: entry.gpoObject.id,
                  scopeObjectId: entry.scopeObject.id,
                  reason: 'blocked-by-inheritance'
                });
              }
              for (let index = effective.length - 1; index >= 0; index -= 1) {
                if (!effective[index].enforced) effective.splice(index, 1);
              }
            }
            const links = Object.values(target.replica.linkedValues)
              .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
              .sort((a, b) => (b.order || 1) - (a.order || 1));
            for (const link of links) {
              const linkOptions = link.options || 0;
              if ((linkOptions & 1) !== 0) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'link-disabled' });
                continue;
              }
              const gpo = target.replica.objects[link.targetObjectId];
              if (!gpo || gpo.lifecycle !== 'live'
                || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'gpo-unavailable' });
                continue;
              }
              const flags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value ?? 0;
              if (typeof flags !== 'number' || !Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
                return failure('DIRECTORY_SCHEMA_VIOLATION', 'A linked GPO has an invalid flags attribute.');
              }
              const categoryDisabled = request.arguments.category === 'user'
                ? (flags & 1) !== 0 : (flags & 2) !== 0;
              if (categoryDisabled) {
                ignored.push({
                  gpoObjectId: gpo.id, scopeObjectId: scope.id,
                  reason: request.arguments.category + '-configuration-disabled'
                });
                continue;
              }
              const functionalityVersion = gpo.attributes.gPCFunctionalityVersion
                ?.find(value => value.type === 'integer')?.value;
              if (functionalityVersion !== 2) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'unsupported-gpo-functionality' });
                continue;
              }
              const descriptor = gpo.securityDescriptorId
                ? target.replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
              if (!descriptor) {
                return failure('DIRECTORY_SCHEMA_VIOLATION',
                  'A linked GPO has no Security Descriptor; security filtering cannot be evaluated safely.');
              }
              const readAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.GenericRead
              });
              if (!readAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-read' });
                continue;
              }
              const applyAccess = evaluateDirectoryAccess({
                descriptor,
                object: gpo,
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                requestedAccessMask: DirectoryAccessMask.ControlAccess,
                objectTypeGuid: 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
              });
              if (!applyAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-apply' });
                continue;
              }
              const visible = projectReadableObject(lab, target.replica, gpo);
              if (!visible) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'query-principal-cannot-read' });
                continue;
              }
              effective.push({
                gpoObject: visible,
                scopeObject: scope,
                linkOrder: link.order || 1,
                linkOptions,
                enforced: (linkOptions & 2) !== 0,
                precedence: effective.length + 1
              });
            }
          }
          return {
            ok: true,
            result: {
              targetObjectId: target.object.id,
              targetDomainControllerId: target.replica.domainControllerId,
              category: request.arguments.category,
              scopeChain: scopes.map(scope => ({
                objectId: scope.id,
                distinguishedName: scope.distinguishedName,
                objectClass: scope.objectClasses.find(name =>
                  ['domainDNS', 'organizationalUnit'].includes(name)) || 'unknown',
                gPOptions: scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0,
                blockInheritance: ((scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0) & 1) !== 0
              })),
              appliedGpos: effective.map((entry, index) => ({
                gpoObject: entry.gpoObject,
                scopeObjectId: entry.scopeObject.id,
                scopeDistinguishedName: entry.scopeObject.distinguishedName,
                linkOrder: entry.linkOrder,
                linkOptions: entry.linkOptions,
                enforced: entry.enforced,
                applicationOrder: index + 1
              })),
              ignoredGpos: ignored
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
            (!request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            && lab.runtimeState.directoryPartitions[replica.partitionId]?.kind === 'domain');
          const inventory = [];
          for (const replica of replicas) {
            const sysvol = lab.runtimeState.sysvolReplicas[replica.domainControllerId];
            const gpcs = Object.values(replica.objects).filter(object =>
              object.lifecycle === 'live' && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer'));
            for (const object of gpcs) {
              const visible = projectReadableObject(lab, replica, object);
              if (!visible) continue;
              const links = Object.values(replica.linkedValues)
                .filter(link => link.kind === 'gpo-link' && link.targetObjectId === object.id)
                .map(link => {
                  const scope = replica.objects[link.sourceObjectId];
                  const projectedScope = scope ? projectReadableObject(lab, replica, scope) : null;
                  return projectedScope ? {
                    sourceObject: projectedScope,
                    order: link.order || 1,
                    options: link.options || 0,
                    version: link.version
                  } : null;
                }).filter((link): link is NonNullable<typeof link> => link !== null)
                .sort((a, b) => a.order - b.order);
              const guid = object.objectGuid.toUpperCase();
              const prefix = 'Policies/{' + guid + '}/';
              const files = Object.values(sysvol?.files || {}).filter(file =>
                file.path.toLowerCase().startsWith(prefix.toLowerCase()))
                .map(file => ({
                  path: file.path,
                  version: file.version,
                  modifiedAt: file.modifiedAt
                })).sort((a, b) => a.path.localeCompare(b.path));
              inventory.push({
                domainControllerId: replica.domainControllerId,
                partitionId: replica.partitionId,
                object: visible,
                links,
                sysvolFiles: files,
                sysvolReplicaVersion: sysvol?.version ?? null
              });
            }
          }
          return { ok: true, result: inventory, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'security-descriptor.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          return descriptor
            ? { ok: true, result: visibleDescriptor(descriptor), directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
        }
        case 'security-descriptor.effective.get': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const inheritedDacl = computeInheritedAces(replica, object, 'dacl');
          if (!inheritedDacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedDacl.message);
          const inheritedSacl = canReadSacl() ? computeInheritedAces(replica, object, 'sacl') : { ok: true as const, aces: [] };
          if (!inheritedSacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedSacl.message);
          return {
            ok: true,
            result: {
              objectId,
              explicit: visibleDescriptor(descriptor),
              inherited: { dacl: inheritedDacl.aces, sacl: inheritedSacl.aces },
              effective: {
                ...visibleDescriptor(descriptor),
                dacl: [...descriptor.dacl, ...inheritedDacl.aces],
                sacl: canReadSacl() ? [...descriptor.sacl, ...inheritedSacl.aces] : []
              },
              ...(authContext ? { saclReadable: canReadSacl() } : {})
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.class.list': {
          return { ok: true, result: Object.values(DIRECTORY_CLASS_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.class.get': {
          const definition = DIRECTORY_CLASS_CATALOG[request.arguments.objectClass];
          return {
            ok: true,
            result: { ...definition, attributes: definition.mayContain.map(name => DIRECTORY_ATTRIBUTE_CATALOG[name]) },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.attribute.list': {
          return { ok: true, result: Object.values(DIRECTORY_ATTRIBUTE_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.attribute.get': {
          const definition = DIRECTORY_ATTRIBUTE_CATALOG[request.arguments.attribute];
          return definition
            ? { ok: true, result: definition, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested Schema Attribute was not found.');
        }
        case 'group.members.list': {
          const groupId = request.arguments.groupId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[groupId]);
          const group = replica?.objects[groupId];
          if (!replica || !group || group.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Group does not exist.');
          if (!group.objectClasses.includes('group')) return failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected Directory Object is not a Group.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Group membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, group, 'member')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading Group membership requires Read Property on member.');
          const members = listGroupMembers(replica, group, domain.domainSid, request.arguments.recursive);
          const visibleMembers: GroupMemberProjection[] = [];
          for (const member of members) {
            const projected = projectReadableObject(lab, replica, member.object);
            const pathsReadable = member.viaGroupIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'member');
            });
            if (!projected || !pathsReadable || (member.membershipTypes.includes('primary-group')
              && !canReadAttribute(lab, replica, member.object, 'primaryGroupID'))) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleMembers.push({ ...member, object: projected });
          }
          return { ok: true, result: { groupId, recursive: request.arguments.recursive, members: visibleMembers }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.memberof.list': {
          const objectId = request.arguments.objectId;
          const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[objectId]);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, object, 'memberof')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading reverse membership requires Read Property on memberOf.');
          const groups = listObjectMemberOfGroups(replica, object, domain.domainSid, request.arguments.recursive);
          const visibleGroups: MemberOfProjection[] = [];
          for (const membership of groups) {
            const projected = projectReadableObject(lab, replica, membership.group);
            const pathsReadable = membership.viaObjectIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'memberof')
                && (!membership.membershipTypes.includes('primary-group') || !isUserOrComputer(source)
                  || canReadAttribute(lab, replica, source, 'primaryGroupID'));
            });
            if (!projected || !pathsReadable || !canReadMembership(lab, replica, membership.group, 'member')) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleGroups.push({ ...membership, group: projected });
          }
          return { ok: true, result: { objectId, recursive: request.arguments.recursive, groups: visibleGroups }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.get': {
          const lookup = request.arguments;
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !lookup.partitionId || replica.partitionId === lookup.partitionId);
          const matches = replicas.flatMap(replica => Object.values(replica.objects)
            .filter(object => {
              if (lookup.objectId) return object.id === lookup.objectId;
              if (lookup.objectGuid) return object.objectGuid.toLowerCase() === lookup.objectGuid.toLowerCase();
              if (lookup.objectSid) return object.objectSid?.toLowerCase() === lookup.objectSid.toLowerCase();
              return object.distinguishedName.toLowerCase() === lookup.distinguishedName?.toLowerCase();
            })
            .map(object => projectReadableObject(lab, replica, object))
            .filter((object): object is DirectoryObjectRecord => object !== null));
          if (!matches.length) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.');
          if (matches.length > 1) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object identifier is ambiguous across Naming Contexts.');
          return { ok: true, result: matches[0], directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.search': {
          const search = request.arguments;
          if (search.filter) {
            const unsupportedAttribute = (() => {
              const visit = (filter: any): string | null => {
                if (filter.op === 'and' || filter.op === 'or') {
                  for (const child of filter.filters) { const result = visit(child); if (result) return result; }
                  return null;
                }
                if (filter.op === 'not') return visit(filter.filter);
                const attribute = String(filter.attribute || '').toLowerCase();
                return DIRECTORY_FILTER_ATTRIBUTES.has(attribute) ? null : attribute;
              };
              return visit(search.filter);
            })();
            if (unsupportedAttribute) return failure('DIRECTORY_FILTER_INVALID', 'The filter uses an attribute that is not supported by the Directory Schema Catalog.', { attribute: unsupportedAttribute });
          }
          const filterAttributes = search.filter ? directoryFilterAttributeNames(search.filter) : [];
          if (authContext && filterAttributes.some(name => !DIRECTORY_IDENTITY_READ_FIELDS.has(name)
            && !(name in DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)
            && !Object.values(DIRECTORY_ATTRIBUTE_CATALOG).some(attribute => attribute.ldapDisplayName.toLowerCase() === name))) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated search supports identity fields, linked membership attributes and cataloged attributes only.');
          }
          const canReadFilterAttribute = (replica: DirectoryReplicaState, object: DirectoryObjectRecord, name: string): boolean => {
            if (name === 'member' || name === 'memberof') return canReadMembership(lab, replica, object, name);
            return canReadAttribute(lab, replica, object, name);
          };
          const candidates = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !search.partitionId || replica.partitionId === search.partitionId)
            .flatMap(replica => Object.values(replica.objects)
              .filter(object => object.lifecycle === 'live' && objectMatchesSearchScope(object, search.baseDn, search.scope))
              // Check all filter leaves before evaluating the expression, including
              // negation and disjunction, so hidden attributes are not searchable.
              .filter(object => filterAttributes.every(name => canReadFilterAttribute(replica, object, name)))
              .map(object => projectSearchObject(lab, replica, object,
                filterAttributes.filter(name => name === 'member' || name === 'memberof')))
              .filter((object): object is DirectoryObjectRecord => object !== null))
            .filter(object => !search.filter || matchesDirectoryFilter(object, search.filter))
            .sort((left, right) => left.distinguishedName.localeCompare(right.distinguishedName));
          const total = candidates.length;
          const objects = candidates.slice(search.offset, search.offset + search.pageSize);
          const nextOffset = search.offset + objects.length < total ? search.offset + objects.length : null;
          return {
            ok: true,
            result: { objects, total, offset: search.offset, pageSize: search.pageSize, nextOffset },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
      }
    } catch (cause) {
      return failure('DIRECTORY_NOT_FOUND', cause instanceof Error ? cause.message : 'The Lab could not be read.');
    }

    return failure('DIRECTORY_NOT_SUPPORTED', 'The requested Directory Engine operation is not implemented in this phase.', { operation });
  }
}