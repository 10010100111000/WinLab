import { z } from 'zod';
import type { DirectoryObjectRecord, DirectoryAttributeValue, LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { DirectoryEngine, type DirectoryEngineResult } from '../directory/DirectoryEngine';
import type { DirectoryAuthContext, DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { NetworkEngine, type HostUdpDeliveryPath } from '../network/NetworkEngine';
import type { KerberosApAuthentication, KerberosApResult } from './KerberosApEngine';
import {
  decodeLdapRequest,
  decodeLdapResponse,
  encodeAddRequest,
  encodeBindRequest,
  encodeBindResponse,
  encodeDeleteRequest,
  encodeGuidValue,
  encodeModifyRequest,
  encodeSaslBindRequest,
  encodeSearchDone,
  encodeSearchEntry,
  encodeSearchRequest,
  encodeSidValue,
  encodeUnbindRequest,
  encodeWriteResponse,
  LdapWireError,
  type LdapAttributeValues,
  type LdapFilter,
  type LdapRequest
} from './LdapWire';

const ipv4 = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/);
const BindArgumentsSchema = z.object({
  serverAddress: ipv4,
  identity: z.string().trim().min(1).max(2048),
  password: z.string().max(1024)
}).strict();

const RootDseArgumentsSchema = z.object({
  serverAddress: ipv4,
  attributes: z.array(z.string().min(1).max(128)).max(128).default([]),
  filter: z.unknown().optional()
}).strict();

const SearchArgumentsSchema = z.object({
  baseDn: z.string().min(1).max(2048),
  scope: z.enum(['base', 'one-level', 'subtree']).default('subtree'),
  filter: z.unknown().optional(),
  attributes: z.array(z.string().min(1).max(128)).max(128).default([]),
  pageSize: z.number().int().min(0).max(500).default(0),
  cookie: z.string().max(128).optional(),
  sizeLimit: z.number().int().min(0).max(10000).default(0),
  timeLimit: z.number().int().min(0).max(300).default(0),
  typesOnly: z.boolean().default(false)
}).strict();

export interface LdapBoundConnection {
  sessionId: string;
  callerMachineId: string;
  runtimeId: string;
  domainControllerId: string;
  domainControllerMachineId: string;
  domainControllerRuntimeId: string;
  domainId: string;
  serverAddress: string;
  expiresAt: number;
  authenticationType?: 'password' | 'kerberos';
  /** Negotiated SASL security layer; 'sign'/'seal' satisfy LDAP signing. */
  securityLayer?: 'none' | 'sign' | 'seal';
}

export interface LdapKerberosApVerifier {
  authenticate(
    labId: string,
    serviceMachineId: string,
    expectedServicePrincipalName: string,
    requestPayload: Uint8Array
  ): Promise<KerberosApResult<KerberosApAuthentication>>;
}

export interface LdapServiceOptions {
  kerberosAp?: LdapKerberosApVerifier;
  /** Require a SASL sign/seal security layer on Kerberos binds. Default true. */
  requireSigning?: boolean;
}

const SaslBindArgumentsSchema = z.object({
  serverAddress: ipv4,
  mechanism: z.enum(['GSSAPI', 'GSS-SPNEGO']).default('GSSAPI'),
  /** Base64 Kerberos AP-REQ (or SPNEGO token wrapping one). */
  apReq: z.string().min(1).max(65536),
  /** RFC 4752 security layer the client offers after bind. */
  securityLayer: z.enum(['none', 'sign', 'seal']).default('sign')
}).strict();

const LdapAttributeValuesSchema = z.object({
  type: z.string().min(1).max(128),
  values: z.array(z.string().max(2048)).max(64)
}).strict();

const WriteArgumentsSchema = z.discriminatedUnion('operation', [
  z.object({
    operation: z.literal('add'),
    dn: z.string().min(1).max(2048),
    attributes: z.array(LdapAttributeValuesSchema).min(1).max(64)
  }).strict(),
  z.object({
    operation: z.literal('modify'),
    dn: z.string().min(1).max(2048),
    changes: z.array(z.object({
      operation: z.enum(['add', 'delete', 'replace']),
      attribute: LdapAttributeValuesSchema
    }).strict()).min(1).max(64)
  }).strict(),
  z.object({
    operation: z.literal('delete'),
    dn: z.string().min(1).max(2048)
  }).strict()
]);

export interface LdapWritePublicResult {
  resultCode: number;
  diagnosticMessage: string;
  dn: string;
}

export interface LdapServiceError {
  code: string;
  message: string;
}

export type LdapServiceResult<T> = { ok: true; result: T } | { ok: false; error: LdapServiceError };

export interface LdapBindPublicResult {
  authenticated: boolean;
  resultCode: number;
  diagnosticMessage: string;
  principalSid?: string;
  principalName?: string;
  domainDnsName?: string;
  tokenSids?: string[];
  serverAddress: string;
  serverMachineId: string;
  expiresAt?: number;
}

export interface LdapSearchEntry {
  dn: string;
  attributes: Record<string, string[]>;
}

export interface LdapSearchPublicResult {
  resultCode: number;
  diagnosticMessage: string;
  entries: LdapSearchEntry[];
  total: number;
  nextCookie: string | null;
  auditEvents?: Array<{
    objectId: string;
    eventId: string;
    distinguishedName: string;
    principalSid: string;
    requestedAccessMask: number;
    attributeNames: string[];
  }>;
}

interface DirectoryTarget {
  dcId: string;
  machineId: string;
  runtimeId: string;
  domainId: string;
  partitionId: string;
}

interface PagingCursor {
  sessionId: string;
  callerMachineId: string;
  runtimeId: string;
  domainControllerId: string;
  query: string;
  offset: number;
  expiresAt: number;
}

const LDAP_RESULT = {
  success: 0,
  protocolError: 2,
  timeLimitExceeded: 3,
  sizeLimitExceeded: 4,
  authMethodNotSupported: 7,
  noSuchObject: 32,
  invalidCredentials: 49,
  insufficientAccessRights: 50,
  serverDown: 81,
  invalidDNSyntax: 34,
  filterError: 87,
  unavailableCriticalExtension: 12,
  unwillingToPerform: 53,
  adminLimitExceeded: 11
} as const;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const fail = <T = never>(code: string, message: string): LdapServiceResult<T> => ({
  ok: false, error: { code, message }
});

function randomMessageId(): number {
  const value = new Uint32Array(1);
  crypto.getRandomValues(value);
  return (value[0] % 0x7ffffffe) + 1;
}

function randomSourcePort(): number {
  const value = new Uint16Array(1);
  crypto.getRandomValues(value);
  return 49152 + (value[0] % 16384);
}

function bytesToHex(value: Uint8Array): string {
  return [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function bytesToBase64(value: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let output = '';
  for (let index = 0; index < value.length; index += 3) {
    const a = value[index];
    const hasB = index + 1 < value.length;
    const hasC = index + 2 < value.length;
    const b = hasB ? value[index + 1] : 0;
    const c = hasC ? value[index + 2] : 0;
    output += alphabet[a >> 2];
    output += alphabet[((a & 3) << 4) | (b >> 4)];
    output += hasB ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
    output += hasC ? alphabet[c & 63] : '=';
  }
  return output;
}

function base64ToBytes(value: string): Uint8Array {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error('Invalid LDAP paging cookie encoding.');
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const output: number[] = [];
  for (let index = 0; index < value.length; index += 4) {
    const a = alphabet.indexOf(value[index]);
    const b = alphabet.indexOf(value[index + 1]);
    const c = value[index + 2] === '=' ? 0 : alphabet.indexOf(value[index + 2]);
    const d = value[index + 3] === '=' ? 0 : alphabet.indexOf(value[index + 3]);
    output.push((a << 2) | (b >> 4));
    if (value[index + 2] !== '=') output.push(((b & 15) << 4) | (c >> 2));
    if (value[index + 3] !== '=') output.push(((c & 3) << 6) | d);
  }
  return Uint8Array.from(output);
}

function sameReversePath(request: HostUdpDeliveryPath, response: HostUdpDeliveryPath): boolean {
  return response.sourceMachineId === request.destinationMachineId
    && response.sourceInterfaceId === request.destinationInterfaceId
    && response.sourceAddress === request.destinationAddress
    && response.sourcePort === request.destinationPort
    && response.destinationMachineId === request.sourceMachineId
    && response.destinationInterfaceId === request.sourceInterfaceId
    && response.destinationAddress === request.sourceAddress
    && response.destinationPort === request.sourcePort
    && response.segmentId === request.segmentId;
}

function activeDirectoryTarget(lab: LabRecord, path: HostUdpDeliveryPath): DirectoryTarget | null {
  if (path.destinationPort !== 389) return null;
  const machine = lab.runtimeState.machines[path.destinationMachineId];
  const facts = lab.runtimeState.machineCapabilities[path.destinationMachineId];
  const nic = lab.runtimeState.machineNetworks[path.destinationMachineId]?.interfaces[path.destinationInterfaceId];
  if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready'
    || !facts || !facts.runtimeId || !facts.installedRoles.includes('AD-Domain-Services')
    || facts.windowsServices.NTDS !== 'running' || !nic || nic.adminState !== 'up'
    || !nic.addresses.some(address => address.address === path.destinationAddress)) return null;

  const controllers = Object.values(lab.runtimeState.domainControllers).filter(dc =>
    dc.machineId === path.destinationMachineId && dc.promotionState === 'active' && dc.ntdsServiceState === 'running'
  );
  if (controllers.length !== 1) return null;
  const dc = controllers[0];
  const domain = lab.runtimeState.domains[dc.domainId];
  if (!domain) return null;
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
    item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable'
  );
  if (!replica) return null;
  return {
    dcId: dc.id,
    machineId: dc.machineId,
    runtimeId: facts.runtimeId,
    domainId: domain.id,
    partitionId: domain.namingContextPartitionId
  };
}

function mapDirectoryFailure(result: Extract<DirectoryEngineResult<unknown>, { ok: false }>): number {
  switch (result.error.code) {
    case 'DIRECTORY_NOT_AUTHORIZED': return LDAP_RESULT.insufficientAccessRights;
    case 'DIRECTORY_NOT_FOUND': return LDAP_RESULT.noSuchObject;
    case 'DIRECTORY_FILTER_INVALID':
    case 'DIRECTORY_INVALID_REQUEST': return LDAP_RESULT.filterError;
    case 'DIRECTORY_NOT_SUPPORTED': return LDAP_RESULT.unwillingToPerform;
    default: return LDAP_RESULT.unwillingToPerform;
  }
}

function toDirectoryFilter(filter: LdapFilter): Record<string, unknown> {
  if (filter.op === 'and' || filter.op === 'or') {
    return { op: filter.op, filters: filter.filters.map(toDirectoryFilter) };
  }
  if (filter.op === 'not') return { op: 'not', filter: toDirectoryFilter(filter.filter) };
  if (filter.op === 'eq') {
    const attribute = filter.attribute.toLowerCase();
    if (attribute === 'objectsid') return { op: 'eq', attribute: filter.attribute, value: { type: 'sid', value: filter.value } };
    if (attribute === 'objectguid') return { op: 'eq', attribute: filter.attribute, value: { type: 'guid', value: filter.value } };
    if (['distinguishedname', 'member', 'memberof', 'manager'].includes(attribute)) {
      return { op: 'eq', attribute: filter.attribute, value: { type: 'dn', value: filter.value } };
    }
    if (['useraccountcontrol', 'primarygroupid', 'grouptype', 'versionnumber', 'flags'].includes(attribute)
      && /^-?\d+$/.test(filter.value)) {
      return { op: 'eq', attribute: filter.attribute, value: { type: 'integer', value: Number(filter.value) } };
    }
    return { op: 'eq', attribute: filter.attribute, value: { type: 'string', value: filter.value } };
  }
  if (filter.op === 'present') return { op: 'present', attribute: filter.attribute };
  if (filter.op !== 'substring') throw new Error('Unsupported LDAP filter.');
  return {
    op: 'substring',
    attribute: filter.attribute,
    ...(filter.initial !== undefined ? { initial: filter.initial } : {}),
    any: filter.any,
    ...(filter.final !== undefined ? { final: filter.final } : {})
  };
}

function encodeDirectoryAttributeValue(value: DirectoryAttributeValue): Uint8Array {
  if (value.type === 'guid') return encodeGuidValue(value.value);
  if (value.type === 'sid') return encodeSidValue(value.value);
  if (value.type === 'binary-base64') return base64ToBytes(value.value);
  if (value.type === 'boolean') return encoder.encode(value.value ? 'TRUE' : 'FALSE');
  if (value.type === 'integer') return encoder.encode(String(value.value));
  return encoder.encode(value.value);
}

function decodeAttributeValue(value: Uint8Array): string {
  try {
    return decoder.decode(value);
  } catch {
    return 'base64:' + bytesToBase64(value);
  }
}

function objectLdapAttributes(object: DirectoryObjectRecord, requested: string[], typesOnly: boolean) {
  const source: Record<string, DirectoryAttributeValue[]> = { ...object.attributes };
  source.objectClass = object.objectClasses.map(value => ({ type: 'string', value }));
  source.objectGUID = [{ type: 'guid', value: object.objectGuid }];
  if (object.objectSid) source.objectSid = [{ type: 'sid', value: object.objectSid }];
  source.distinguishedName = [{ type: 'dn', value: object.distinguishedName }];
  source.name = [{ type: 'string', value: object.rdnValue }];

  const noAttributes = requested.some(value => value === '1.1');
  if (noAttributes) return [];
  const wildcard = requested.length === 0 || requested.includes('*');
  const names = wildcard ? Object.keys(source) : requested;
  const attributes: Array<{ type: string; values: Uint8Array[] }> = [];
  const seen = new Set<string>();
  for (const requestedName of names) {
    const key = Object.keys(source).find(candidate => candidate.toLowerCase() === requestedName.toLowerCase());
    if (!key || seen.has(key.toLowerCase())) continue;
    seen.add(key.toLowerCase());
    const values = typesOnly ? [] : source[key].map(encodeDirectoryAttributeValue);
    if (values.length || typesOnly) attributes.push({ type: key, values });
  }
  return attributes;
}


function stringAttribute(object: DirectoryObjectRecord | undefined, name: string): string | undefined {
  if (!object) return undefined;
  const key = Object.keys(object.attributes).find(value => value.toLowerCase() === name.toLowerCase());
  const value = key ? object.attributes[key].find(item => item.type === 'string') : undefined;
  return value?.type === 'string' ? value.value : undefined;
}

function rootDseAttributes(lab: LabRecord, target: DirectoryTarget): Record<string, string[]> {
  const dc = lab.runtimeState.domainControllers[target.dcId];
  const domain = lab.runtimeState.domains[target.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  const domainPartition = lab.runtimeState.directoryPartitions[target.partitionId];
  const domainReplica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
    item.domainControllerId === target.dcId && item.partitionId === target.partitionId && item.mode === 'writable'
  );
  const configurationPartition = forest && lab.runtimeState.directoryPartitions[forest.configurationPartitionId];
  const schemaPartition = forest && lab.runtimeState.directoryPartitions[forest.schemaPartitionId];
  const rootDomain = forest && lab.runtimeState.domains[forest.rootDomainId];
  const rootDomainPartition = rootDomain && lab.runtimeState.directoryPartitions[rootDomain.namingContextPartitionId];
  const configurationReplica = configurationPartition && Object.values(lab.runtimeState.directoryReplicas).find(item =>
    item.domainControllerId === target.dcId && item.partitionId === configurationPartition.id
  );
  const server = configurationReplica?.objects[dc.serverObjectId];
  const settings = configurationReplica?.objects[dc.ntdsSettingsObjectId];
  const computerDn = stringAttribute(server, 'serverReference');
  const computer = computerDn && domainReplica
    ? Object.values(domainReplica.objects).find(object => object.distinguishedName.toLowerCase() === computerDn.toLowerCase())
    : undefined;
  const dnsHostName = stringAttribute(computer, 'dNSHostName');
  const namingContexts = Object.values(lab.runtimeState.directoryPartitions)
    .filter(partition => partition.forestId === domain.forestId)
    .map(partition => partition.namingContextDn);
  const attributes: Record<string, string[]> = {
    objectClass: ['top', 'rootDSE'],
    defaultNamingContext: [domainPartition.namingContextDn],
    rootDomainNamingContext: [rootDomainPartition?.namingContextDn || domainPartition.namingContextDn],
    configurationNamingContext: configurationPartition ? [configurationPartition.namingContextDn] : [],
    schemaNamingContext: schemaPartition ? [schemaPartition.namingContextDn] : [],
    namingContexts,
    supportedLDAPVersion: ['3'],
    supportedControl: ['1.2.840.113556.1.4.319'],
    supportedCapabilities: ['1.2.840.113556.1.4.800'],
    isSynchronized: [dc.ntdsServiceState === 'running' ? 'TRUE' : 'FALSE'],
    isGlobalCatalogReady: [dc.isGlobalCatalog ? 'TRUE' : 'FALSE'],
    highestCommittedUSN: [String(domainReplica?.highestCommittedUsn || 0)]
  };
  if (dnsHostName) attributes.dnsHostName = [dnsHostName];
  if (server?.distinguishedName) attributes.serverName = [server.distinguishedName];
  if (settings?.distinguishedName) attributes.dsServiceName = [settings.distinguishedName];
  return attributes;
}

function matchesRootDseFilter(attributes: Record<string, string[]>, filter: LdapFilter): boolean {
  if ('filters' in filter) {
    return filter.op === 'and'
      ? filter.filters.every(child => matchesRootDseFilter(attributes, child))
      : filter.filters.some(child => matchesRootDseFilter(attributes, child));
  }
  if ('filter' in filter) return !matchesRootDseFilter(attributes, filter.filter);
  if (!('attribute' in filter)) return false;
  const key = Object.keys(attributes).find(name => name.toLowerCase() === filter.attribute.toLowerCase());
  const values = key ? attributes[key] : [];
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') return values.some(value => value.toLowerCase() === filter.value.toLowerCase());
  if (filter.op !== 'substring') return false;
  return values.some(value => {
    const candidate = value.toLowerCase();
    const initial = filter.initial?.toLowerCase();
    const final = filter.final?.toLowerCase();
    if (initial !== undefined && !candidate.startsWith(initial)) return false;
    if (final !== undefined && !candidate.endsWith(final)) return false;
    let cursor = initial?.length || 0;
    for (const part of filter.any) {
      const found = candidate.indexOf(part.toLowerCase(), cursor);
      if (found < 0) return false;
      cursor = found + part.length;
    }
    return cursor <= candidate.length - (final?.length || 0);
  });
}

function encodeRootDseAttributes(
  source: Record<string, string[]>,
  requested: string[]
): Array<{ type: string; values: Uint8Array[] }> {
  if (requested.includes('1.1')) return [];
  const names = requested.length === 0 || requested.includes('*') ? Object.keys(source) : requested;
  const result: Array<{ type: string; values: Uint8Array[] }> = [];
  const seen = new Set<string>();
  for (const name of names) {
    const key = Object.keys(source).find(value => value.toLowerCase() === name.toLowerCase());
    if (!key || seen.has(key.toLowerCase())) continue;
    seen.add(key.toLowerCase());
    result.push({ type: key, values: source[key].map(value => encoder.encode(value)) });
  }
  return result;
}

function splitDn(dn: string): string[] {
  const parts: string[] = [];
  let current = '';
  for (let index = 0; index < dn.length; index += 1) {
    const char = dn[index];
    if (char === '\\' && index + 1 < dn.length) {
      current += char + dn[index + 1];
      index += 1;
    } else if (char === ',') {
      parts.push(current.trim());
      current = '';
    } else {
      current += char;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function firstRdn(dn: string): { type: string; value: string } | null {
  const first = splitDn(dn)[0];
  if (!first) return null;
  const eq = first.indexOf('=');
  if (eq <= 0) return null;
  return {
    type: first.slice(0, eq).trim(),
    value: first.slice(eq + 1).trim().replace(/\\(.)/g, '$1')
  };
}

function parentDistinguishedName(dn: string): string | null {
  const parts = splitDn(dn);
  return parts.length > 1 ? parts.slice(1).join(',') : null;
}

const INTEGER_ATTRIBUTES = new Set([
  'useraccountcontrol', 'primarygroupid', 'grouptype', 'versionnumber', 'flags', 'instancetype'
]);

function toDirectoryValue(attribute: string, value: string): DirectoryAttributeValue {
  const name = attribute.toLowerCase();
  if (INTEGER_ATTRIBUTES.has(name) && /^-?\d+$/.test(value)) {
    return { type: 'integer', value: Number(value) };
  }
  if (['distinguishedname', 'member', 'memberof', 'manager'].includes(name)) {
    return { type: 'dn', value };
  }
  if (name === 'objectsid') return { type: 'sid', value };
  if (name === 'objectguid') return { type: 'guid', value };
  return { type: 'string', value };
}

function publicEntry(entry: Extract<ReturnType<typeof decodeLdapResponse>, { kind: 'search-entry' }>): LdapSearchEntry {
  const attributes: Record<string, string[]> = {};
  for (const attribute of entry.attributes) {
    attributes[attribute.type] = attribute.values.map(decodeAttributeValue);
  }
  return { dn: entry.objectName, attributes };
}

export class LdapServiceEngine {
  private readonly paging = new Map<string, PagingCursor>();

  constructor(
    private readonly repository: LabRepository,
    private readonly networkEngine: NetworkEngine,
    private readonly directoryEngine: DirectoryEngine,
    private readonly authenticationEngine: DirectoryAuthenticationEngine,
    private readonly now: () => number = () => Date.now(),
    private readonly options: LdapServiceOptions = {}
  ) {}

  private async deliverRequest(
    labId: string,
    callerMachineId: string,
    serverAddress: string,
    payload: Uint8Array,
    correlationId: string
  ): Promise<LdapServiceResult<HostUdpDeliveryPath>> {
    const delivery = await this.networkEngine.deliverTcpPdu(labId, {
      sourceMachineId: callerMachineId,
      sourcePort: randomSourcePort(),
      destinationAddress: serverAddress,
      destinationPort: 389,
      payload,
      correlationId
    });
    if (!delivery.ok) {
      return fail('LDAP_SERVER_UNAVAILABLE', delivery.error.message);
    }
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== serverAddress
      || path.destinationPort !== 389 || path.payloadLength !== payload.length) {
      return fail('LDAP_ENDPOINT_CHANGED', 'The LDAP request reached an unexpected network endpoint.');
    }
    return { ok: true, result: path };
  }

  private async deliverResponse(
    labId: string,
    requestPath: HostUdpDeliveryPath,
    payload: Uint8Array,
    correlationId: string
  ): Promise<LdapServiceResult<void>> {
    const delivery = await this.networkEngine.deliverTcpPdu(labId, {
      sourceMachineId: requestPath.destinationMachineId,
      sourcePort: requestPath.destinationPort,
      destinationAddress: requestPath.sourceAddress,
      destinationPort: requestPath.sourcePort,
      payload,
      correlationId
    }, true);
    if (!delivery.ok) return fail('LDAP_RESPONSE_UNREACHABLE', delivery.error.message);
    if (!sameReversePath(requestPath, delivery.result) || delivery.result.payloadLength !== payload.length) {
      return fail('LDAP_RESPONSE_ENDPOINT_CHANGED', 'The LDAP response did not return to the original client endpoint.');
    }
    return { ok: true, result: undefined };
  }


  async searchRootDse(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<LdapSearchPublicResult>> {
    const parsed = RootDseArgumentsSchema.safeParse(argumentsValue);
    if (!parsed.success) return fail('LDAP_INVALID_REQUEST', 'The LDAP RootDSE arguments failed validation.');
    const messageId = randomMessageId();
    let requestPayload: Uint8Array;
    try {
      requestPayload = encodeSearchRequest({
        messageId,
        baseDn: '',
        scope: 'base',
        filter: (parsed.data.filter || { op: 'present', attribute: 'supportedLDAPVersion' }) as LdapFilter,
        attributes: parsed.data.attributes,
        pageSize: 0
      });
    } catch (cause) {
      return fail('LDAP_INVALID_FILTER', cause instanceof Error ? cause.message : 'The LDAP RootDSE filter is invalid.');
    }
    const delivery = await this.deliverRequest(labId, callerMachineId, parsed.data.serverAddress, requestPayload, correlationId);
    if (!delivery.ok) return delivery;
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('LDAP_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const target = activeDirectoryTarget(lab, delivery.result);
    if (!target) return fail('LDAP_SERVER_UNAVAILABLE', 'The destination does not expose an active AD DS LDAP endpoint.');
    let request: LdapRequest;
    try { request = decodeLdapRequest(requestPayload); }
    catch (cause) { return fail('LDAP_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'The RootDSE request could not be decoded.'); }
    if (request.kind !== 'search' || request.messageId !== messageId || request.baseDn !== ''
      || request.scope !== 'base' || request.pageSize !== 0 || request.cookie.length) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP endpoint received an invalid RootDSE Search request.');
    }
    const source = rootDseAttributes(lab, target);
    const matched = matchesRootDseFilter(source, request.filter);
    const entries: LdapSearchEntry[] = [];
    if (matched) {
      const payload = encodeSearchEntry(messageId, '', encodeRootDseAttributes(source, request.attributes));
      const sent = await this.deliverResponse(labId, delivery.result, payload, correlationId);
      if (!sent.ok) return sent;
      const decoded = decodeLdapResponse(payload);
      if (decoded.kind !== 'search-entry' || decoded.messageId !== messageId) {
        return fail('LDAP_PROTOCOL_ERROR', 'The RootDSE SearchResultEntry did not match the request.');
      }
      entries.push(publicEntry(decoded));
    }
    const donePayload = encodeSearchDone(messageId, LDAP_RESULT.success);
    const doneSent = await this.deliverResponse(labId, delivery.result, donePayload, correlationId);
    if (!doneSent.ok) return doneSent;
    const done = decodeLdapResponse(donePayload);
    if (done.kind !== 'search-done' || done.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The RootDSE SearchResultDone did not match the request.');
    }
    return {
      ok: true,
      result: {
        resultCode: done.resultCode,
        diagnosticMessage: done.diagnosticMessage,
        entries,
        total: entries.length,
        nextCookie: null
      }
    };
  }

  async bind(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<{ connection?: LdapBoundConnection; response: LdapBindPublicResult }>> {
    const parsed = BindArgumentsSchema.safeParse(argumentsValue);
    if (!parsed.success) return fail('LDAP_INVALID_REQUEST', 'The LDAP Bind arguments failed validation.');
    const messageId = randomMessageId();
    let requestPayload: Uint8Array;
    try {
      requestPayload = encodeBindRequest(messageId, parsed.data.identity, parsed.data.password);
    } catch (cause) {
      return fail('LDAP_INVALID_REQUEST', cause instanceof Error ? cause.message : 'The LDAP Bind request is invalid.');
    }
    const delivery = await this.deliverRequest(labId, callerMachineId, parsed.data.serverAddress, requestPayload, correlationId);
    if (!delivery.ok) return delivery;
    let request: LdapRequest;
    try {
      request = decodeLdapRequest(requestPayload);
    } catch (cause) {
      return fail('LDAP_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'The LDAP Bind request could not be decoded.');
    }
    if (request.kind !== 'bind' || request.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP endpoint received an unexpected operation.');
    }

    let lab: LabRecord;
    try {
      lab = await this.repository.getLab(labId);
    } catch {
      return fail('LDAP_SERVER_UNAVAILABLE', 'The Lab state could not be read.');
    }
    const target = activeDirectoryTarget(lab, delivery.result);
    if (!target) return fail('LDAP_SERVER_UNAVAILABLE', 'The destination does not expose an active AD DS LDAP endpoint.');

    const authenticated = await this.authenticationEngine.authenticate(
      labId, callerMachineId, runtimeId, request.name, request.password, target.dcId
    );
    const resultCode = authenticated.ok ? LDAP_RESULT.success
      : authenticated.code === 'INVALID_CREDENTIALS' || authenticated.code === 'ACCOUNT_DISABLED'
        ? LDAP_RESULT.invalidCredentials
        : authenticated.code === 'DOMAIN_CONTROLLER_UNAVAILABLE' ? LDAP_RESULT.serverDown
          : LDAP_RESULT.invalidCredentials;
    const diagnosticMessage = resultCode === LDAP_RESULT.success ? '' : 'The user name or password is incorrect.';
    const responsePayload = encodeBindResponse(messageId, resultCode, diagnosticMessage);
    const responseDelivery = await this.deliverResponse(labId, delivery.result, responsePayload, correlationId);
    if (!responseDelivery.ok) {
      if (authenticated.ok) this.authenticationEngine.revoke(
        authenticated.session.sessionId, labId, callerMachineId, runtimeId
      );
      return responseDelivery;
    }
    const response = decodeLdapResponse(responsePayload);
    if (response.kind !== 'bind' || response.messageId !== messageId) {
      if (authenticated.ok) this.authenticationEngine.revoke(
        authenticated.session.sessionId, labId, callerMachineId, runtimeId
      );
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP Bind response did not match the request.');
    }
    const publicResult: LdapBindPublicResult = {
      authenticated: response.resultCode === LDAP_RESULT.success,
      resultCode: response.resultCode,
      diagnosticMessage: response.diagnosticMessage,
      serverAddress: parsed.data.serverAddress,
      serverMachineId: target.machineId,
      ...(authenticated.ok ? {
        principalSid: authenticated.session.principalSid,
        principalName: authenticated.session.principalName,
        domainDnsName: authenticated.session.domainDnsName,
        tokenSids: [...authenticated.session.tokenSids],
        expiresAt: authenticated.session.expiresAt
      } : {})
    };
    if (!authenticated.ok) return { ok: true, result: { response: publicResult } };
    const connection: LdapBoundConnection = {
      sessionId: authenticated.session.sessionId,
      callerMachineId,
      runtimeId,
      domainControllerId: target.dcId,
      domainControllerMachineId: target.machineId,
      domainControllerRuntimeId: target.runtimeId,
      domainId: target.domainId,
      serverAddress: parsed.data.serverAddress,
      expiresAt: authenticated.session.expiresAt
    };
    return { ok: true, result: { connection, response: publicResult } };
  }

  /**
   * SASL/GSSAPI Kerberos bind. The AP-REQ is verified by the existing
   * KerberosApEngine against LDAP/<dc-fqdn>; the directory session is then
   * issued by DirectoryAuthenticationEngine.authenticateKerberos, so account
   * state, lockout and token construction share the existing authority.
   * LDAP signing: when required (default), the client must negotiate the
   * RFC 4752 sign or seal security layer; 'none' is rejected with
   * unwillingToPerform, mirroring a DC with LDAP signing required.
   */
  async bindSasl(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<{ connection?: LdapBoundConnection; response: LdapBindPublicResult }>> {
    const parsed = SaslBindArgumentsSchema.safeParse(argumentsValue);
    if (!parsed.success) return fail('LDAP_INVALID_REQUEST', 'The LDAP SASL Bind arguments failed validation.');
    if (!this.options.kerberosAp) {
      return fail('LDAP_SASL_UNAVAILABLE', 'Kerberos SASL bind is not configured on this Host.');
    }
    let apReq: Uint8Array;
    try { apReq = base64ToBytes(parsed.data.apReq); }
    catch { return fail('LDAP_INVALID_REQUEST', 'The Kerberos AP-REQ is not valid Base64.'); }
    const messageId = randomMessageId();
    let requestPayload: Uint8Array;
    try {
      requestPayload = encodeSaslBindRequest(messageId, parsed.data.mechanism, apReq);
    } catch (cause) {
      return fail('LDAP_INVALID_REQUEST', cause instanceof Error ? cause.message : 'The LDAP SASL Bind request is invalid.');
    }
    const delivery = await this.deliverRequest(labId, callerMachineId, parsed.data.serverAddress, requestPayload, correlationId);
    if (!delivery.ok) return delivery;
    let request: LdapRequest;
    try { request = decodeLdapRequest(requestPayload); }
    catch (cause) { return fail('LDAP_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'The SASL Bind request could not be decoded.'); }
    if (request.kind !== 'sasl-bind' || request.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP endpoint received an unexpected operation.');
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('LDAP_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const target = activeDirectoryTarget(lab, delivery.result);
    if (!target) return fail('LDAP_SERVER_UNAVAILABLE', 'The destination does not expose an active AD DS LDAP endpoint.');

    const requireSigning = this.options.requireSigning !== false;
    const layer = parsed.data.securityLayer;
    const respond = async (
      resultCode: number, diagnosticMessage: string,
      extra?: Partial<LdapBindPublicResult>, connection?: LdapBoundConnection
    ): Promise<LdapServiceResult<{ connection?: LdapBoundConnection; response: LdapBindPublicResult }>> => {
      // RFC 4752 security-layer offer: layer byte + max buffer size (3 bytes).
      const layerByte = layer === 'seal' ? 4 : layer === 'sign' ? 2 : 1;
      const serverSaslCreds = resultCode === LDAP_RESULT.success
        ? Uint8Array.from([layerByte, 0xff, 0xff, 0xff]) : undefined;
      const payload = encodeBindResponse(messageId, resultCode, diagnosticMessage, '', serverSaslCreds);
      const sent = await this.deliverResponse(labId, delivery.result, payload, correlationId);
      if (!sent.ok) return sent;
      const response = decodeLdapResponse(payload);
      if (response.kind !== 'bind' || response.messageId !== messageId) {
        return fail('LDAP_PROTOCOL_ERROR', 'The LDAP SASL Bind response did not match the request.');
      }
      return {
        ok: true,
        result: {
          ...(connection ? { connection } : {}),
          response: {
            authenticated: response.resultCode === LDAP_RESULT.success,
            resultCode: response.resultCode,
            diagnosticMessage: response.diagnosticMessage,
            serverAddress: parsed.data.serverAddress,
            serverMachineId: target.machineId,
            ...extra
          }
        }
      };
    };

    if (requireSigning && layer === 'none') {
      return respond(LDAP_RESULT.unwillingToPerform,
        'The server requires LDAP signing; negotiate the SASL sign or seal security layer.');
    }
    const dnsHostName = rootDseAttributes(lab, target).dnsHostName?.[0];
    if (!dnsHostName) {
      return respond(LDAP_RESULT.serverDown, 'The Domain Controller has no DNS host name for the LDAP SPN.');
    }
    const verified = await this.options.kerberosAp.authenticate(
      labId, target.machineId, 'LDAP/' + dnsHostName, request.credentials
    );
    if (!verified.ok) {
      return respond(LDAP_RESULT.invalidCredentials, 'The Kerberos ticket could not be verified.');
    }
    const authenticated = await this.authenticationEngine.authenticateKerberos(
      labId, callerMachineId, runtimeId, verified.result.clientSid,
      verified.result.authorizationGroups
    );
    if (!authenticated.ok) {
      const code = authenticated.code === 'DOMAIN_CONTROLLER_UNAVAILABLE'
        ? LDAP_RESULT.serverDown : LDAP_RESULT.invalidCredentials;
      return respond(code, 'The Kerberos principal could not be bound to a directory session.');
    }
    const context = this.authenticationEngine.getContext(
      authenticated.session.sessionId, labId, callerMachineId, runtimeId
    );
    if (!context || context.domainControllerId !== target.dcId
      || context.domainControllerMachineId !== target.machineId) {
      this.authenticationEngine.revoke(authenticated.session.sessionId, labId, callerMachineId, runtimeId);
      return respond(LDAP_RESULT.invalidCredentials,
        'The Kerberos session was issued by a different Domain Controller than the LDAP endpoint.');
    }
    const connection: LdapBoundConnection = {
      sessionId: authenticated.session.sessionId,
      callerMachineId,
      runtimeId,
      domainControllerId: target.dcId,
      domainControllerMachineId: target.machineId,
      domainControllerRuntimeId: target.runtimeId,
      domainId: target.domainId,
      serverAddress: parsed.data.serverAddress,
      expiresAt: authenticated.session.expiresAt,
      authenticationType: 'kerberos',
      securityLayer: layer
    };
    return respond(LDAP_RESULT.success, '', {
      principalSid: authenticated.session.principalSid,
      principalName: authenticated.session.principalName,
      domainDnsName: authenticated.session.domainDnsName,
      tokenSids: [...authenticated.session.tokenSids],
      expiresAt: authenticated.session.expiresAt
    }, connection);
  }

  /**
   * Add/Modify/Delete through DirectoryEngine object.* operations, so the
   * same ACL checks, replication and audit path apply as every other
   * directory write. No LDAP-local mutation.
   */
  async write(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    connection: LdapBoundConnection,
    authContext: DirectoryAuthContext,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<LdapWritePublicResult>> {
    const parsed = WriteArgumentsSchema.safeParse(argumentsValue);
    if (!parsed.success) return fail('LDAP_INVALID_REQUEST', 'The LDAP write arguments failed validation.');
    if (connection.callerMachineId !== callerMachineId || connection.runtimeId !== runtimeId
      || connection.sessionId !== authContext.sessionId || connection.domainControllerId !== authContext.domainControllerId
      || connection.domainControllerMachineId !== authContext.domainControllerMachineId
      || connection.domainControllerRuntimeId !== authContext.domainControllerRuntimeId
      || connection.expiresAt <= this.now()) {
      return fail('LDAP_SESSION_INVALID', 'The LDAP Bind session is no longer valid.');
    }
    if (this.options.requireSigning !== false
      && connection.authenticationType === 'kerberos'
      && connection.securityLayer !== 'sign' && connection.securityLayer !== 'seal') {
      return fail('LDAP_SIGNING_REQUIRED', 'LDAP signing is required for writes on this connection.');
    }
    const messageId = randomMessageId();
    let requestPayload: Uint8Array;
    try {
      requestPayload = parsed.data.operation === 'add'
        ? encodeAddRequest(messageId, parsed.data.dn, parsed.data.attributes)
        : parsed.data.operation === 'modify'
          ? encodeModifyRequest(messageId, parsed.data.dn, parsed.data.changes)
          : encodeDeleteRequest(messageId, parsed.data.dn);
    } catch (cause) {
      return fail('LDAP_INVALID_REQUEST', cause instanceof Error ? cause.message : 'The LDAP write request is invalid.');
    }
    const delivery = await this.deliverRequest(labId, callerMachineId, connection.serverAddress, requestPayload, correlationId);
    if (!delivery.ok) return delivery;
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('LDAP_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const target = activeDirectoryTarget(lab, delivery.result);
    if (!target || target.dcId !== connection.domainControllerId
      || target.machineId !== connection.domainControllerMachineId || target.runtimeId !== connection.domainControllerRuntimeId) {
      return fail('LDAP_SERVER_UNAVAILABLE', 'The bound Domain Controller endpoint is no longer available.');
    }
    let request: LdapRequest;
    try { request = decodeLdapRequest(requestPayload); }
    catch (cause) { return fail('LDAP_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'The LDAP write request could not be decoded.'); }
    if (request.kind !== parsed.data.operation || request.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP endpoint received an unexpected operation.');
    }

    const respond = async (resultCode: number, diagnosticMessage: string) => {
      const payload = encodeWriteResponse(parsed.data.operation, messageId, resultCode, diagnosticMessage);
      const sent = await this.deliverResponse(labId, delivery.result, payload, correlationId);
      if (!sent.ok) return sent;
      const response = decodeLdapResponse(payload);
      if (response.kind !== parsed.data.operation || response.messageId !== messageId) {
        return fail('LDAP_PROTOCOL_ERROR', 'The LDAP write response did not match the request.');
      }
      return {
        ok: true as const,
        result: { resultCode: response.resultCode, diagnosticMessage: response.diagnosticMessage, dn: parsed.data.dn }
      };
    };
    const revision = () => this.repository.getLab(labId)
      .then(current => current.runtimeState.directoryRevision);
    const getObject = (dn: string) => this.directoryEngine.execute(
      labId, callerMachineId, runtimeId, 'object.get',
      { partitionId: target.partitionId, distinguishedName: dn }, correlationId, authContext
    );

    if (request.kind === 'add') {
      const parentDn = parentDistinguishedName(request.dn);
      const rdn = firstRdn(request.dn);
      if (!parentDn || !rdn) return respond(LDAP_RESULT.invalidDNSyntax, 'The Add DN has no parent or RDN.');
      const parent = await getObject(parentDn);
      if (!parent.ok) return respond(LDAP_RESULT.noSuchObject, 'The parent object does not exist or is not visible.');
      const objectClass = request.attributes
        .find(attribute => attribute.type.toLowerCase() === 'objectclass')?.values
        .map(value => value.toLowerCase())
        .find(value => ['user', 'group', 'computer', 'organizationalunit', 'container'].includes(value));
      if (!objectClass) return respond(LDAP_RESULT.unwillingToPerform, 'The Add entry must carry a supported objectClass.');
      const attributes: Record<string, DirectoryAttributeValue[]> = {};
      for (const attribute of request.attributes) {
        if (attribute.type.toLowerCase() === 'objectclass') continue;
        attributes[attribute.type] = attribute.values.map(value => toDirectoryValue(attribute.type, value));
      }
      const created = await this.directoryEngine.execute(
        labId, target.machineId, target.runtimeId, 'object.create',
        {
          partitionId: target.partitionId,
          parentObjectId: (parent.result as DirectoryObjectRecord).id,
          objectClass: objectClass === 'organizationalunit' ? 'organizationalUnit' : objectClass,
          rdnValue: rdn.value,
          attributes,
          expectedRevision: await revision()
        },
        correlationId, authContext
      );
      if (!created.ok) return respond(mapDirectoryFailure(created), created.error.message);
      return respond(LDAP_RESULT.success, '');
    }

    const existing = await getObject(request.dn);
    if (!existing.ok) return respond(LDAP_RESULT.noSuchObject, 'The object does not exist or is not visible.');
    const object = existing.result as DirectoryObjectRecord;

    if (request.kind === 'delete') {
      const deleted = await this.directoryEngine.execute(
        labId, target.machineId, target.runtimeId, 'object.delete',
        { objectId: object.id, expectedRevision: await revision() },
        correlationId, authContext
      );
      if (!deleted.ok) return respond(mapDirectoryFailure(deleted), deleted.error.message);
      return respond(LDAP_RESULT.success, '');
    }

    // modify
    const bag: Record<string, DirectoryAttributeValue[]> = {};
    for (const change of request.changes) {
      const key = Object.keys(object.attributes)
        .find(name => name.toLowerCase() === change.attribute.type.toLowerCase()) || change.attribute.type;
      const current = bag[key] ?? object.attributes[key] ?? [];
      const incoming = change.attribute.values.map(value => toDirectoryValue(change.attribute.type, value));
      if (change.operation === 'replace') {
        bag[key] = incoming;
      } else if (change.operation === 'add') {
        const seen = new Set(current.map(value => JSON.stringify(value)));
        bag[key] = [...current, ...incoming.filter(value => !seen.has(JSON.stringify(value)))];
      } else {
        const removing = new Set(incoming.map(value => JSON.stringify(value)));
        bag[key] = change.attribute.values.length
          ? current.filter(value => !removing.has(JSON.stringify(value))) : [];
      }
    }
    const updated = await this.directoryEngine.execute(
      labId, target.machineId, target.runtimeId, 'object.update',
      { objectId: object.id, attributes: bag, expectedRevision: await revision() },
      correlationId, authContext
    );
    if (!updated.ok) return respond(mapDirectoryFailure(updated), updated.error.message);
    return respond(LDAP_RESULT.success, '');
  }

  async search(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    connection: LdapBoundConnection,
    authContext: DirectoryAuthContext,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<LdapSearchPublicResult>> {
    const parsed = SearchArgumentsSchema.safeParse(argumentsValue);
    if (!parsed.success) return fail('LDAP_INVALID_REQUEST', 'The LDAP Search arguments failed validation.');
    if (connection.callerMachineId !== callerMachineId || connection.runtimeId !== runtimeId
      || connection.sessionId !== authContext.sessionId || connection.domainControllerId !== authContext.domainControllerId
      || connection.domainControllerMachineId !== authContext.domainControllerMachineId
      || connection.domainControllerRuntimeId !== authContext.domainControllerRuntimeId
      || connection.expiresAt <= this.now()) {
      return fail('LDAP_SESSION_INVALID', 'The LDAP Bind session is no longer valid.');
    }
    const messageId = randomMessageId();
    let cookie: Uint8Array;
    try { cookie = parsed.data.cookie ? base64ToBytes(parsed.data.cookie) : new Uint8Array(); }
    catch { return fail('LDAP_INVALID_COOKIE', 'The LDAP paging cookie is not valid Base64.'); }
    let requestPayload: Uint8Array;
    try {
      requestPayload = encodeSearchRequest({
        messageId,
        baseDn: parsed.data.baseDn,
        scope: parsed.data.scope,
        filter: (parsed.data.filter || { op: 'present', attribute: 'objectClass' }) as LdapFilter,
        attributes: parsed.data.attributes,
        pageSize: parsed.data.pageSize,
        cookie,
        sizeLimit: parsed.data.sizeLimit,
        timeLimit: parsed.data.timeLimit,
        typesOnly: parsed.data.typesOnly
      });
    } catch (cause) {
      return fail('LDAP_INVALID_FILTER', cause instanceof Error ? cause.message : 'The LDAP Search filter is invalid.');
    }
    const delivery = await this.deliverRequest(labId, callerMachineId, connection.serverAddress, requestPayload, correlationId);
    if (!delivery.ok) return delivery;
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('LDAP_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const target = activeDirectoryTarget(lab, delivery.result);
    if (!target || target.dcId !== connection.domainControllerId
      || target.machineId !== connection.domainControllerMachineId || target.runtimeId !== connection.domainControllerRuntimeId) {
      return fail('LDAP_SERVER_UNAVAILABLE', 'The bound Domain Controller endpoint is no longer available.');
    }
    let request: LdapRequest;
    try {
      request = decodeLdapRequest(requestPayload);
    } catch (cause) {
      return fail('LDAP_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'The LDAP Search request could not be decoded.');
    }
    if (request.kind !== 'search' || request.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP endpoint received an unexpected operation.');
    }

    const query = JSON.stringify({
      baseDn: request.baseDn.toLowerCase(), scope: request.scope, filter: request.filter,
      attributes: request.attributes.map(value => value.toLowerCase()).sort(),
      sizeLimit: request.sizeLimit, typesOnly: request.typesOnly
    });
    let offset = 0;
    const priorCookie = request.cookie.length ? bytesToBase64(request.cookie) : '';
    if (priorCookie) {
      const cursor = this.paging.get(priorCookie);
      this.paging.delete(priorCookie);
      if (!cursor || cursor.expiresAt <= this.now() || cursor.sessionId !== connection.sessionId
        || cursor.callerMachineId !== callerMachineId || cursor.runtimeId !== runtimeId
        || cursor.domainControllerId !== target.dcId || cursor.query !== query) {
        return this.sendSearchDone(labId, delivery.result, messageId, LDAP_RESULT.protocolError,
          'The LDAP paging cookie is invalid or expired.', [], 0, new Uint8Array(), correlationId);
      }
      offset = cursor.offset;
    } else if (request.cookie.length) {
      return fail('LDAP_INVALID_COOKIE', 'The LDAP paging cookie is invalid.');
    }

    const base = await this.directoryEngine.execute(
      labId, callerMachineId, runtimeId, 'object.get',
      { partitionId: target.partitionId, distinguishedName: request.baseDn },
      correlationId, authContext
    );
    if (!base.ok) {
      return this.sendSearchDone(labId, delivery.result, messageId, LDAP_RESULT.noSuchObject,
        'The requested search base does not exist or is not visible.', [], 0, new Uint8Array(), correlationId);
    }

    const requestedPageSize = request.pageSize;
    const paged = requestedPageSize > 0;
    const maxPageSize = paged ? requestedPageSize : 500;
    const remainingLimit = request.sizeLimit > 0 ? Math.max(0, request.sizeLimit - offset) : maxPageSize;
    const pageSize = Math.max(1, Math.min(maxPageSize, remainingLimit, 500));
    const startedAt = this.now();
    const searched = await this.directoryEngine.execute(
      labId, callerMachineId, runtimeId, 'object.search',
      {
        partitionId: target.partitionId,
        baseDn: request.baseDn,
        scope: request.scope,
        filter: toDirectoryFilter(request.filter),
        pageSize,
        offset
      },
      correlationId, authContext
    );
    if (!searched.ok) {
      const code = mapDirectoryFailure(searched);
      return this.sendSearchDone(labId, delivery.result, messageId, code,
        searched.error.message, [], 0, new Uint8Array(), correlationId);
    }
    if (request.timeLimit > 0 && this.now() - startedAt > request.timeLimit * 1000) {
      return this.sendSearchDone(labId, delivery.result, messageId, LDAP_RESULT.timeLimitExceeded,
        'The LDAP Search time limit was exceeded.', [], 0, new Uint8Array(), correlationId);
    }
    const page = searched.result as {
      objects: DirectoryObjectRecord[];
      total: number;
      nextOffset: number | null;
    };
    const entries: LdapSearchEntry[] = [];
    const auditEvents: NonNullable<LdapSearchPublicResult['auditEvents']> = [];
    for (const object of page.objects) {
      const audit = await this.directoryEngine.execute(
        labId, callerMachineId, runtimeId, 'security-descriptor.audit-check',
        {
          objectId: object.id,
          requestedAccessMask: 0x00000010 | 0x00000004,
          outcome: 'success',
          attributeNames: request.attributes
        },
        correlationId, authContext
      );
      if (!audit.ok) {
        const code = mapDirectoryFailure(audit);
        return this.sendSearchDone(labId, delivery.result, messageId, code,
          audit.error.message, entries, page.total, new Uint8Array(), correlationId);
      }
      const auditResult = audit.result as { matched: boolean; eventId?: string };
      if (auditResult.matched && auditResult.eventId) auditEvents.push({
        objectId: object.id,
        eventId: auditResult.eventId,
        distinguishedName: object.distinguishedName,
        principalSid: authContext.principalSid,
        requestedAccessMask: 0x00000010 | 0x00000004,
        attributeNames: request.attributes.slice()
      });
      let entryPayload: Uint8Array;
      try {
        entryPayload = encodeSearchEntry(messageId, object.distinguishedName,
          objectLdapAttributes(object, request.attributes, request.typesOnly));
      } catch (cause) {
        return this.sendSearchDone(labId, delivery.result, messageId, LDAP_RESULT.adminLimitExceeded,
          cause instanceof Error ? cause.message : 'A SearchResultEntry exceeds the bounded LDAP PDU size.',
          entries, page.total, new Uint8Array(), correlationId);
      }
      const sent = await this.deliverResponse(labId, delivery.result, entryPayload, correlationId);
      if (!sent.ok) return sent;
      const decoded = decodeLdapResponse(entryPayload);
      if (decoded.kind !== 'search-entry' || decoded.messageId !== messageId) {
        return fail('LDAP_PROTOCOL_ERROR', 'The LDAP SearchResultEntry did not match the request.');
      }
      entries.push(publicEntry(decoded));
    }

    let nextCookie = new Uint8Array();
    let resultCode: number = LDAP_RESULT.success;
    if (request.sizeLimit > 0 && page.total > request.sizeLimit) {
      resultCode = LDAP_RESULT.sizeLimitExceeded;
    } else if (paged && page.nextOffset !== null) {
      this.prunePagingCursors();
      nextCookie = crypto.getRandomValues(new Uint8Array(16));
      this.paging.set(bytesToBase64(nextCookie), {
        sessionId: connection.sessionId,
        callerMachineId,
        runtimeId,
        domainControllerId: target.dcId,
        query,
        offset: page.nextOffset,
        expiresAt: this.now() + 60_000
      });
    } else if (!paged && page.total > pageSize) {
      resultCode = LDAP_RESULT.sizeLimitExceeded;
    }

    const donePayload = encodeSearchDone(
      messageId, resultCode, resultCode === LDAP_RESULT.success ? '' : 'The LDAP Search result limit was exceeded.',
      paged ? page.total : 0, nextCookie, '', paged
    );
    const doneDelivery = await this.deliverResponse(labId, delivery.result, donePayload, correlationId);
    if (!doneDelivery.ok) return doneDelivery;
    const done = decodeLdapResponse(donePayload);
    if (done.kind !== 'search-done' || done.messageId !== messageId) {
      return fail('LDAP_PROTOCOL_ERROR', 'The LDAP SearchResultDone did not match the request.');
    }
    return {
      ok: true,
      result: {
        resultCode: done.resultCode,
        diagnosticMessage: done.diagnosticMessage,
        entries,
        total: page.total,
        nextCookie: nextCookie.length ? bytesToBase64(nextCookie) : null,
        auditEvents
      }
    };
  }

  private async sendSearchDone(
    labId: string,
    path: HostUdpDeliveryPath,
    messageId: number,
    resultCode: number,
    diagnosticMessage: string,
    entries: LdapSearchEntry[],
    total: number,
    cookie: Uint8Array,
    correlationId: string
  ): Promise<LdapServiceResult<LdapSearchPublicResult>> {
    const payload = encodeSearchDone(messageId, resultCode, diagnosticMessage, 0, cookie);
    const sent = await this.deliverResponse(labId, path, payload, correlationId);
    if (!sent.ok) return sent;
    return { ok: true, result: { resultCode, diagnosticMessage, entries, total, nextCookie: null } };
  }

  async unbind(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    connection: LdapBoundConnection,
    correlationId: string = crypto.randomUUID()
  ): Promise<LdapServiceResult<{ unbound: boolean }>> {
    if (connection.callerMachineId !== callerMachineId || connection.runtimeId !== runtimeId) {
      return fail('LDAP_SESSION_INVALID', 'The LDAP Bind session belongs to another Runtime.');
    }
    this.authenticationEngine.revoke(connection.sessionId, labId, callerMachineId, runtimeId);
    for (const [key, cursor] of this.paging) {
      if (cursor.sessionId === connection.sessionId) this.paging.delete(key);
    }
    try {
      const payload = encodeUnbindRequest(randomMessageId());
      const delivery = await this.deliverRequest(labId, callerMachineId, connection.serverAddress, payload, correlationId);
      if (delivery.ok) decodeLdapRequest(payload);
    } catch {
      // Local session revocation is authoritative even when the remote endpoint is unavailable.
    }
    return { ok: true, result: { unbound: true } };
  }

  private prunePagingCursors(): void {
    for (const [key, cursor] of this.paging) {
      if (cursor.expiresAt <= this.now()) this.paging.delete(key);
    }
    while (this.paging.size >= 256) {
      const first = this.paging.keys().next().value;
      if (!first) break;
      this.paging.delete(first);
    }
  }
}
