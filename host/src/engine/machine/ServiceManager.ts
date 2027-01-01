import type { MachineEventBus } from './MachineEventBus';
import type { PortBindingTable, PortHandler, TransportProtocol } from './PortBindingTable';
import { GENERIC_MAPPINGS, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
  srmAccessCheck, subjectFromSids } from '../security/SecurityReferenceMonitor';

export type ServiceStartupType = 'auto' | 'manual' | 'disabled';
export type ServiceRuntimeStatus = 'stopped' | 'starting' | 'running' | 'stopping' | 'failed';

export interface ServicePortDeclaration {
  readonly protocol: TransportProtocol;
  readonly port: number;
  readonly address?: string;
  readonly description?: string;
  readonly handler: PortHandler;
}

export interface ServiceLifecycleContext {
  readonly machineId: string;
  readonly serviceName: string;
  readonly ports: PortBindingTable;
  /** Read a machine extension domain (e.g. a teaching service's
   *  configured bind address) without coupling plugins to the kernel. */
  readonly extensionState?: <T>(key: string) => T | undefined;
}

/** Service-object access rights (Win32 service security). The mask
 *  values are the real SERVICE_* / standard-rights bits; SDDL letters
 *  and GENERIC_* mapping are derived from them, never the reverse. */
export type ServiceRight =
  | 'queryConfig' | 'changeConfig' | 'queryStatus' | 'enumerateDependents'
  | 'start' | 'stop' | 'pauseContinue' | 'interrogate' | 'userDefinedControl'
  | 'delete' | 'readSecurity' | 'writeDac' | 'writeOwner';
export const SERVICE_RIGHT_MASKS: Readonly<Record<ServiceRight, number>> = {
  queryConfig: 0x0001,        // SERVICE_QUERY_CONFIG
  changeConfig: 0x0002,       // SERVICE_CHANGE_CONFIG
  queryStatus: 0x0004,        // SERVICE_QUERY_STATUS
  enumerateDependents: 0x0008, // SERVICE_ENUMERATE_DEPENDENTS
  start: 0x0010,              // SERVICE_START
  stop: 0x0020,               // SERVICE_STOP
  pauseContinue: 0x0040,      // SERVICE_PAUSE_CONTINUE
  interrogate: 0x0080,        // SERVICE_INTERROGATE
  userDefinedControl: 0x0100, // SERVICE_USER_DEFINED_CONTROL
  delete: 0x00010000,         // DELETE
  readSecurity: READ_CONTROL,
  writeDac: WRITE_DAC,
  writeOwner: WRITE_OWNER
};
/** SERVICE_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | 0x1FF. */
export const SERVICE_ALL_ACCESS = 0x000f01ff;
const SERVICE_RIGHTS_BY_MASK = (Object.entries(SERVICE_RIGHT_MASKS) as Array<[ServiceRight, number]>)
  .sort((a, b) => a[1] - b[1]);

export interface ServiceAce { readonly sid: string; readonly type: 'allow' | 'deny'; readonly rights: readonly ServiceRight[] }
/** The service object's own security descriptor, held by the host SCM
 *  as the single authority: owner, primary group and DACL. There is
 *  no SACL in this model; sdset with an S: section fails explicitly
 *  instead of pretending the audit ACL was stored. */
export interface ServiceSecurityDescriptor {
  readonly ownerSid: string;
  readonly groupSid: string;
  readonly daclProtected: boolean;
  readonly dacl: readonly ServiceAce[];
}
/** Caller token facts from the host-issued projection: group
 *  attributes and integrity ride along so the SRM sees deny-only and
 *  disabled groups exactly as the token carries them. */
export interface ServiceCaller {
  readonly principalSid?: string;
  readonly tokenSids: readonly string[];
  readonly denyOnlySids?: readonly string[];
  readonly groups?: readonly { sid: string; attributes: number }[];
  readonly integrityRid?: number;
}
export class ServiceError extends Error {
  constructor(readonly code: number, message: string) { super(message); this.name = 'ServiceError'; }
}
/** Default service DACL, modelled on the descriptor Windows gives a
 *  typical service (SY control without change-config, BA full, local
 *  users query-only): sdshow renders it as
 *  D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)
 *    (A;;CCLCSWLOCRRC;;;BU)(A;;CCLCSWLOCRRC;;;AU)
 *  Interactive/Service (IU/SU) in the real default are replaced by
 *  BU/AU here because lab tokens carry Users/Authenticated Users. */
export const DEFAULT_SERVICE_DACL: readonly ServiceAce[] = [
  { sid: 'S-1-5-18', type: 'allow',
    rights: ['queryConfig','queryStatus','enumerateDependents','start','stop','pauseContinue','interrogate','userDefinedControl','readSecurity'] },
  { sid: 'S-1-5-32-544', type: 'allow',
    rights: ['queryConfig','changeConfig','queryStatus','enumerateDependents','start','stop','pauseContinue','interrogate','userDefinedControl','delete','readSecurity','writeDac','writeOwner'] },
  { sid: 'S-1-5-32-545', type: 'allow',
    rights: ['queryConfig','queryStatus','enumerateDependents','interrogate','userDefinedControl','readSecurity'] },
  { sid: 'S-1-5-11', type: 'allow',
    rights: ['queryConfig','queryStatus','enumerateDependents','interrogate','userDefinedControl','readSecurity'] }
];
export const DEFAULT_SERVICE_OWNER_SID = 'S-1-5-32-544';
export const DEFAULT_SERVICE_GROUP_SID = 'S-1-5-32-544';

/* ------------------------------------------------------------------ */
/* SDDL for the service object (sc.exe sdshow / sdset).                */
/* Rights letters are the service-object table, not file letters:     */
/* CC DC LC SW RP WP DT LO CR SD RC WD WO, plus generic GA/GR/GW/GX   */
/* which expand through the SRM service generic mapping.              */
/* ------------------------------------------------------------------ */
const SDDL_RIGHT_LETTERS: ReadonlyArray<readonly [ServiceRight, string]> = [
  ['queryConfig', 'CC'], ['changeConfig', 'DC'], ['queryStatus', 'LC'],
  ['enumerateDependents', 'SW'], ['start', 'RP'], ['stop', 'WP'],
  ['pauseContinue', 'DT'], ['interrogate', 'LO'], ['userDefinedControl', 'CR'],
  ['delete', 'SD'], ['readSecurity', 'RC'], ['writeDac', 'WD'], ['writeOwner', 'WO']
];
const SDDL_GENERIC_MASKS: Readonly<Record<string, number>> = {
  GA: GENERIC_MAPPINGS.service.all,
  GR: GENERIC_MAPPINGS.service.read,
  GW: GENERIC_MAPPINGS.service.write,
  GX: GENERIC_MAPPINGS.service.execute
};
/** Well-known SID aliases used in SDDL (subset covering service DACLs). */
const SDDL_SID_ALIASES: Readonly<Record<string, string>> = {
  WD: 'S-1-1-0',   // Everyone
  CO: 'S-1-3-0',   // Creator Owner
  CG: 'S-1-3-1',   // Creator Group
  OW: 'S-1-3-4',   // Owner Rights
  NU: 'S-1-5-2',   // Network
  IU: 'S-1-5-4',   // Interactive
  SU: 'S-1-5-6',   // Service
  AN: 'S-1-5-7',   // Anonymous
  AU: 'S-1-5-11',  // Authenticated Users
  SY: 'S-1-5-18',  // Local System
  LS: 'S-1-5-19',  // Local Service
  NS: 'S-1-5-20',  // Network Service
  BA: 'S-1-5-32-544', // Builtin Administrators
  BU: 'S-1-5-32-545', // Builtin Users
  BG: 'S-1-5-32-546', // Builtin Guests
  PU: 'S-1-5-32-547', // Power Users
  AO: 'S-1-5-32-548', // Account Operators
  SO: 'S-1-5-32-549', // Server Operators
  PO: 'S-1-5-32-550', // Print Operators
  BO: 'S-1-5-32-551', // Backup Operators
  RE: 'S-1-5-32-552', // Replicator
  RU: 'S-1-5-32-554'  // Pre-Windows 2000 Compatible Access
};
const SDDL_ALIAS_BY_SID: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(SDDL_SID_ALIASES).map(([alias, sid]) => [sid, alias]));

function sddlError(detail: string): ServiceError {
  return new ServiceError(87, `The parameter is incorrect. ${detail}`);
}
function parseSddlSid(token: string): string {
  const alias = SDDL_SID_ALIASES[token.toUpperCase()];
  if (alias) return alias;
  if (/^S-\d+(-\d+)+$/i.test(token)) return token.toUpperCase();
  throw sddlError(`"${token}" is not a valid SID or SDDL SID alias.`);
}
function formatSddlSid(sid: string): string {
  return SDDL_ALIAS_BY_SID[sid.toUpperCase()] ?? sid.toUpperCase();
}
function rightsFromMask(mask: number): ServiceRight[] {
  return SERVICE_RIGHTS_BY_MASK.filter(([, bit]) => mask & bit).map(([right]) => right);
}
function maskFromRights(rights: readonly ServiceRight[]): number {
  return rights.reduce((mask, right) => mask | SERVICE_RIGHT_MASKS[right], 0);
}
/** Canonical DACL order: explicit deny ACEs before explicit allow
 *  ACEs, stable within each class (service ACEs are never inherited). */
function canonicalDacl(dacl: readonly ServiceAce[]): ServiceAce[] {
  return dacl
    .map((ace, index) => ({ ace, index }))
    .sort((a, b) => (a.ace.type === b.ace.type ? a.index - b.index
      : a.ace.type === 'deny' ? -1 : 1))
    .map(({ ace }) => ({ sid: ace.sid.toUpperCase(), type: ace.type,
      rights: rightsFromMask(maskFromRights(ace.rights)) }));
}
function cloneDescriptor(descriptor: ServiceSecurityDescriptor): ServiceSecurityDescriptor {
  return {
    ownerSid: descriptor.ownerSid.toUpperCase(),
    groupSid: descriptor.groupSid.toUpperCase(),
    daclProtected: Boolean(descriptor.daclProtected),
    dacl: canonicalDacl(descriptor.dacl)
  };
}
function descriptorEquals(a: ServiceSecurityDescriptor, b: ServiceSecurityDescriptor): boolean {
  return JSON.stringify(cloneDescriptor(a)) === JSON.stringify(cloneDescriptor(b));
}

/** Sections present in an sdset argument; absent sections are left
 *  unchanged, exactly as SetServiceObjectSecurity applies only the
 *  SECURITY_INFORMATION parts the descriptor carries. */
export interface ParsedServiceSddl {
  readonly ownerSid?: string;
  readonly groupSid?: string;
  readonly daclProtected?: boolean;
  readonly dacl?: ServiceAce[];
}

export function parseServiceSddl(sddl: string): ParsedServiceSddl {
  const text = String(sddl ?? '').trim();
  if (!text) throw sddlError('The security descriptor string is empty.');
  if (/\s/.test(text)) throw sddlError('The security descriptor string contains whitespace.');
  const parsed: { -readonly [K in keyof ParsedServiceSddl]: ParsedServiceSddl[K] } = {};
  const seen = new Set<string>();
  let at = 0;
  while (at < text.length) {
    const header = text.slice(at).match(/^([A-Za-z]):/);
    if (!header)
      throw sddlError('The security descriptor string must contain only O:, G:, D: and S: sections.');
    const letter = header[1].toUpperCase();
    at += 2;
    if (seen.has(letter)) throw sddlError(`Duplicate ${letter}: section.`);
    seen.add(letter);
    if (letter === 'S')
      throw sddlError('SACL (S:) is not supported for service objects in WinLab; '
        + 'the security descriptor was not changed.');
    if (letter === 'O' || letter === 'G') {
      // Owner/group value is one SID or two-letter alias, immediately
      // followed by the next section header (O:BAG:BAD:...).
      const rest = text.slice(at);
      const sidMatch = rest.match(/^S-\d+(-\d+)+/i) ?? rest.match(/^[A-Za-z]{2}/);
      if (!sidMatch) throw sddlError(`The ${letter}: section has no SID.`);
      const sid = parseSddlSid(sidMatch[0]);
      at += sidMatch[0].length;
      if (letter === 'O') parsed.ownerSid = sid; else parsed.groupSid = sid;
      continue;
    }
    if (letter !== 'D') throw sddlError(`Unknown section "${letter}:".`);
    // DACL control flags precede the ACE list: only P (protected) is
    // modelled; AR/AI auto-inheritance flags are rejected, not dropped.
    let flags = '';
    for (;;) {
      const rest = text.slice(at);
      if (/^(AR|AI)/i.test(rest)) { flags += rest.slice(0, 2).toUpperCase(); at += 2; }
      else if (/^P/i.test(rest) && !/^P:/i.test(rest)) { flags += 'P'; at += 1; }
      else break;
    }
    if (flags && flags !== 'P')
      throw sddlError(`DACL flags "${flags}" are not supported for service objects in WinLab; `
        + 'only D:P (protected) is modelled.');
    parsed.daclProtected = flags === 'P';
    const aces: ServiceAce[] = [];
    while (text[at] === '(') {
      const close = text.indexOf(')', at);
      if (close < 0) throw sddlError('Malformed ACE list in the D: section.');
      const aceText = text.slice(at, close + 1);
      const fields = text.slice(at + 1, close).split(';');
      at = close + 1;
      if (fields.length !== 6)
        throw sddlError(`ACE "${aceText}" must have six fields `
          + '(type;flags;rights;object-guid;inherit-guid;sid).');
      const [type, aceFlags, rightsText, objectGuid, inheritGuid, sidText] = fields;
      if (type !== 'A' && type !== 'D')
        throw sddlError(`ACE type "${type}" is not supported in a service DACL in WinLab; `
          + 'only A (allow) and D (deny) are modelled.');
      if (aceFlags)
        throw sddlError(`ACE flags "${aceFlags}" are not supported for service objects in WinLab.`);
      if (objectGuid || inheritGuid)
        throw sddlError('Object ACEs (with GUID fields) are not supported for service objects in WinLab.');
      if (!rightsText || rightsText.length % 2 !== 0)
        throw sddlError(`ACE rights "${rightsText}" must be pairs of SDDL rights letters.`);
      let mask = 0;
      for (let pos = 0; pos < rightsText.length; pos += 2) {
        const pair = rightsText.slice(pos, pos + 2).toUpperCase();
        const generic = SDDL_GENERIC_MASKS[pair];
        if (generic !== undefined) { mask |= generic; continue; }
        const right = SDDL_RIGHT_LETTERS.find(([, letters]) => letters === pair)?.[0];
        if (!right)
          throw sddlError(`"${pair}" is not a service-object SDDL rights code.`);
        mask |= SERVICE_RIGHT_MASKS[right];
      }
      aces.push({ sid: parseSddlSid(sidText),
        type: type === 'D' ? 'deny' : 'allow', rights: rightsFromMask(mask) });
    }
    parsed.dacl = canonicalDacl(aces);
  }
  return parsed;
}

/** sdshow form. Real sc.exe asks only for DACL|SACL and prints no
 *  O:/G: and an audit S: section; WinLab has no service SACL and
 *  prints owner/group so sdset -> sdshow round-trips the whole
 *  descriptor the host holds. */
export function formatServiceSddl(descriptor: ServiceSecurityDescriptor): string {
  const normalized = cloneDescriptor(descriptor);
  const aces = normalized.dacl.map(ace => {
    const letters = SDDL_RIGHT_LETTERS
      .filter(([right]) => ace.rights.includes(right))
      .map(([, pair]) => pair).join('');
    return `(${ace.type === 'deny' ? 'D' : 'A'};;${letters};;;${formatSddlSid(ace.sid)})`;
  }).join('');
  return `O:${formatSddlSid(normalized.ownerSid)}G:${formatSddlSid(normalized.groupSid)}`
    + `D:${normalized.daclProtected ? 'P' : ''}${aces}`;
}

export interface ServicePluginDefinition {
  readonly name: string;
  readonly displayName: string;
  readonly description?: string;
  readonly roleId?: string;
  readonly defaultStartupType: ServiceStartupType;
  readonly delayedAutoStart?: boolean;
  readonly logonAccount?: string;
  readonly binaryPath?: string;
  readonly serviceType?: 'own' | 'share';
  /** Initial DACL only: once registered, the descriptor lives in the
   *  SCM record (mutable via sdset, persisted), not in the plugin. */
  readonly securityDescriptor?: readonly ServiceAce[];
  readonly securityOwnerSid?: string;
  readonly securityGroupSid?: string;
  readonly dependsOn?: readonly string[];
  readonly unstoppable?: boolean;
  readonly ports?:
    | readonly ServicePortDeclaration[]
    | ((ctx: ServiceLifecycleContext) => readonly ServicePortDeclaration[]);
  readonly onStart?: (ctx: ServiceLifecycleContext) => Promise<void> | void;
  readonly onStop?: (ctx: ServiceLifecycleContext) => Promise<void> | void;
}

export interface ServiceView {
  readonly name: string;
  readonly displayName: string;
  readonly description: string;
  readonly roleId: string | null;
  readonly startupType: ServiceStartupType;
  readonly delayedAutoStart: boolean;
  readonly logonAccount: string;
  readonly binaryPath: string;
  readonly serviceType: 'own' | 'share';
  readonly securityDescriptor: ServiceSecurityDescriptor;
  readonly status: ServiceRuntimeStatus;
  readonly dependsOn: string[];
  readonly dependents: string[];
  readonly unstoppable: boolean;
  readonly lastError: string | null;
  readonly startedAt: number | null;
}

export interface PersistedServiceConfig {
  readonly startupType: ServiceStartupType;
  readonly delayedAutoStart?: boolean;
  /** Present only when sdset moved the descriptor away from the
   *  plugin default. A save without it (older save, or descriptor
   *  reset to default) means the plugin default; no migration. */
  readonly securityDescriptor?: ServiceSecurityDescriptor;
}
export interface ServiceAuditEntry {
  readonly action: string; readonly serviceName: string; readonly ok: boolean;
  readonly code?: number; readonly callerSids?: string[];
  /** Config target (startup type) for 'config' entries. */
  readonly detail?: string;
}

interface InternalServiceRecord {
  readonly plugin: ServicePluginDefinition;
  // Persistent configuration
  startupType: ServiceStartupType;
  delayedAutoStart: boolean;
  /** Host-authoritative service-object security descriptor. */
  securityDescriptor: ServiceSecurityDescriptor;
  // Volatile RAM state
  status: ServiceRuntimeStatus;
  lastError: string | null;
  startedAt: number | null;
}

/**
 * Plugin-driven Service Control Manager for a single Machine.
 * - Separates persistent config (startupType) from volatile runtime status.
 * - Enforces dependency topological ordering with cycle detection.
 * - Automatically binds declared ports on start() (with full rollback on error)
 *   and releases all owned ports on stop() or machine shutdown().
 */
export class ServiceManager {
  private readonly records = new Map<string, InternalServiceRecord>();
  private readonly persistedOverrides = new Map<string, PersistedServiceConfig>();
  private readonly auditLog: ServiceAuditEntry[] = [];
  private readonly machineId: string;
  private readonly ports: PortBindingTable;
  private readonly events: MachineEventBus;

  private readonly extensionStateReader?: <T>(key: string) => T | undefined;

  constructor(machineId: string, ports: PortBindingTable, events: MachineEventBus,
    extensionStateReader?: <T>(key: string) => T | undefined) {
    this.machineId = machineId;
    this.ports = ports;
    this.extensionStateReader = extensionStateReader;
    this.events = events;
  }

  register(plugin: ServicePluginDefinition): void {
    const key = plugin.name.trim().toLowerCase();
    if (!key) {
      throw new Error('ServicePluginDefinition requires a non-empty name.');
    }
    if (this.records.has(key)) {
      throw new Error(`Service "${plugin.name}" is already registered on machine "${this.machineId}".`);
    }
    const override = this.persistedOverrides.get(key);
    this.records.set(key, {
      plugin,
      startupType: override?.startupType ?? plugin.defaultStartupType,
      delayedAutoStart: override?.delayedAutoStart ?? plugin.delayedAutoStart ?? false,
      securityDescriptor: override?.securityDescriptor
        ? cloneDescriptor(override.securityDescriptor)
        : this.pluginDescriptor(plugin),
      status: 'stopped',
      lastError: null,
      startedAt: null
    });
  }

  private pluginDescriptor(plugin: ServicePluginDefinition): ServiceSecurityDescriptor {
    return cloneDescriptor({
      ownerSid: plugin.securityOwnerSid ?? DEFAULT_SERVICE_OWNER_SID,
      groupSid: plugin.securityGroupSid ?? DEFAULT_SERVICE_GROUP_SID,
      daclProtected: false,
      dacl: plugin.securityDescriptor ?? DEFAULT_SERVICE_DACL
    });
  }

  /** Keep the not-yet-registered override map in step with a live
   *  record, so export after unregister still carries the config. */
  private syncPersistedOverride(record: InternalServiceRecord): void {
    const descriptor = descriptorEquals(record.securityDescriptor, this.pluginDescriptor(record.plugin))
      ? undefined : cloneDescriptor(record.securityDescriptor);
    this.persistedOverrides.set(record.plugin.name.toLowerCase(), {
      startupType: record.startupType,
      delayedAutoStart: record.delayedAutoStart,
      ...(descriptor ? { securityDescriptor: descriptor } : {})
    });
  }

  async unregister(name: string): Promise<boolean> {
    const key = name.trim().toLowerCase();
    const record = this.records.get(key);
    if (!record) return false;
    if (record.status === 'running' || record.status === 'starting') {
      await this.stop(record.plugin.name, { force: true });
    }
    this.records.delete(key);
    return true;
  }

  has(name: string): boolean {
    return this.records.has(name.trim().toLowerCase());
  }

  get(name: string): ServiceView | undefined {
    const record = this.records.get(name.trim().toLowerCase());
    return record ? this.toView(record) : undefined;
  }

  list(): ServiceView[] {
    return [...this.records.values()]
      .map(record => this.toView(record))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  setStartupType(name: string, startupType: ServiceStartupType,
    options: { delayedAutoStart?: boolean; caller?: ServiceCaller } = {}): ServiceView {
    const record = this.requireRecord(name);
    this.authorize(record, 'changeConfig', options.caller, 'config');
    const delayed = startupType === 'auto' ? (options.delayedAutoStart ?? record.delayedAutoStart) : false;
    if (record.startupType !== startupType || record.delayedAutoStart !== delayed) {
      record.startupType = startupType;
      record.delayedAutoStart = delayed;
      this.syncPersistedOverride(record);
      this.audit('config', record, true, undefined, options.caller,
        delayed ? 'auto-delayed' : startupType);
      this.emitStatus(record);
      this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'services' });
    }
    return this.toView(record);
  }

  /** Service-object checkpoint of the host SRM (M6): deny-only and
   *  disabled groups, canonical ACE order and mandatory integrity
   *  NoWriteUp (a Low token cannot start/stop/reconfigure a service
   *  or rewrite its DACL) are the SRM's semantics. The descriptor is
   *  the SCM record's own (owner + DACL), so owner implicit
   *  READ_CONTROL/WRITE_DAC applies, and a numeric mask may carry
   *  GENERIC_READ/WRITE/EXECUTE/ALL bits, mapped by the SRM with the
   *  real service generic mapping (GR=0x2008D, GW=0x20002,
   *  GX=0x20170). No caller means SCM/system internal. */
  accessCheck(name: string, right: ServiceRight | number, caller?: ServiceCaller): boolean {
    const record = this.requireRecord(name);
    if (!caller) return true;
    const mask = typeof right === 'number' ? right : SERVICE_RIGHT_MASKS[right];
    const denyOnly = new Set((caller.denyOnlySids ?? []).map(x => x.toUpperCase()));
    const subject = subjectFromSids({
      userSid: caller.principalSid ?? caller.tokenSids[0] ?? '',
      groups: caller.groups,
      enabledSids: caller.groups ? undefined
        : caller.tokenSids.filter(sid => !denyOnly.has(sid.toUpperCase())),
      denyOnlySids: caller.groups ? undefined : caller.denyOnlySids,
      integrityRid: caller.integrityRid
    });
    const descriptor = record.securityDescriptor;
    return srmAccessCheck(subject, {
      ownerSid: descriptor.ownerSid,
      dacl: descriptor.dacl.map(ace => ({ sid: ace.sid, type: ace.type,
        mask: maskFromRights(ace.rights) }))
    }, mask, {
      genericObjectType: 'service',
      // Owner is usually the Administrators group: an enabled
      // Administrators token holds the owner implicit rights, a
      // filtered (deny-only) one can still read the descriptor.
      ownerGroupReadControl: true,
      ownerGroupImplicitMask: READ_CONTROL | WRITE_DAC,
      writeClassMask: SERVICE_RIGHT_MASKS.changeConfig | SERVICE_RIGHT_MASKS.start
        | SERVICE_RIGHT_MASKS.stop | SERVICE_RIGHT_MASKS.pauseContinue
        | SERVICE_RIGHT_MASKS.userDefinedControl | SERVICE_RIGHT_MASKS.delete
        | WRITE_DAC | WRITE_OWNER,
      readClassMask: SERVICE_RIGHT_MASKS.queryConfig | SERVICE_RIGHT_MASKS.queryStatus
        | SERVICE_RIGHT_MASKS.enumerateDependents | SERVICE_RIGHT_MASKS.interrogate,
      executeClassMask: SERVICE_RIGHT_MASKS.start | SERVICE_RIGHT_MASKS.stop
        | SERVICE_RIGHT_MASKS.pauseContinue | SERVICE_RIGHT_MASKS.userDefinedControl
    }).granted;
  }

  /** Named status query (sc.exe query / Get-Service): opens the
   *  service object with SERVICE_QUERY_STATUS. Enumeration of all
   *  services is an SCM-level operation and stays unchecked. */
  queryStatus(name: string, caller?: ServiceCaller): ServiceView {
    const record = this.requireRecord(name);
    this.authorize(record, 'queryStatus', caller, 'queryStatus');
    return this.toView(record);
  }

  /** Named configuration query (sc.exe qc): SERVICE_QUERY_CONFIG. */
  queryConfig(name: string, caller?: ServiceCaller): ServiceView {
    const record = this.requireRecord(name);
    this.authorize(record, 'queryConfig', caller, 'queryConfig');
    return this.toView(record);
  }

  /** QueryServiceObjectSecurity (sc.exe sdshow): READ_CONTROL. */
  getSecurityDescriptor(name: string, caller?: ServiceCaller):
      { descriptor: ServiceSecurityDescriptor; sddl: string } {
    const record = this.requireRecord(name);
    this.authorize(record, 'readSecurity', caller, 'sdshow');
    this.audit('sdshow', record, true, undefined, caller);
    const descriptor = cloneDescriptor(record.securityDescriptor);
    return { descriptor, sddl: formatServiceSddl(descriptor) };
  }

  /** SetServiceObjectSecurity (sc.exe sdset): WRITE_DAC for the D:
   *  section, WRITE_OWNER for O:/G:. Only sections present in the
   *  SDDL are applied. A denied or malformed sdset changes nothing. */
  setSecurityDescriptor(name: string, sddl: string, caller?: ServiceCaller):
      { descriptor: ServiceSecurityDescriptor; sddl: string } {
    const record = this.requireRecord(name);
    let parsed: ParsedServiceSddl;
    try {
      parsed = parseServiceSddl(sddl);
    } catch (error) {
      this.audit('sdset', record, false,
        error instanceof ServiceError ? error.code : 87, caller);
      throw error;
    }
    const required = (parsed.dacl !== undefined ? WRITE_DAC : 0)
      | (parsed.ownerSid !== undefined || parsed.groupSid !== undefined ? WRITE_OWNER : 0);
    if (!required) {
      this.audit('sdset', record, false, 87, caller);
      throw sddlError('The security descriptor string sets no owner, group or DACL.');
    }
    this.authorizeMask(record, required, caller, 'sdset');
    const next = cloneDescriptor(record.securityDescriptor);
    record.securityDescriptor = cloneDescriptor({
      ownerSid: parsed.ownerSid ?? next.ownerSid,
      groupSid: parsed.groupSid ?? next.groupSid,
      daclProtected: parsed.dacl !== undefined
        ? Boolean(parsed.daclProtected) : next.daclProtected,
      dacl: parsed.dacl ?? next.dacl
    });
    this.syncPersistedOverride(record);
    this.audit('sdset', record, true, undefined, caller);
    this.emitStatus(record);
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'services' });
    const descriptor = cloneDescriptor(record.securityDescriptor);
    return { descriptor, sddl: formatServiceSddl(descriptor) };
  }

  /** Authorization checkpoint for adapters that must check access
   *  before a state-dependent step (e.g. service logon) while the
   *  operation itself re-checks inside the SCM. Audits a denial. */
  authorizeAccess(name: string, right: ServiceRight, caller: ServiceCaller | undefined,
    action: string): void {
    this.authorize(this.requireRecord(name), right, caller, action);
  }

  auditEntries(): ServiceAuditEntry[] { return this.auditLog.map(e => ({ ...e })); }

  private authorize(record: InternalServiceRecord, right: ServiceRight,
    caller: ServiceCaller | undefined, action: string): void {
    this.authorizeMask(record, SERVICE_RIGHT_MASKS[right], caller, action);
  }

  private authorizeMask(record: InternalServiceRecord, mask: number,
    caller: ServiceCaller | undefined, action: string): void {
    if (this.accessCheck(record.plugin.name, mask, caller)) return;
    this.audit(action, record, false, 5, caller);
    throw new ServiceError(5, `Access is denied.`);
  }

  private audit(action: string, record: InternalServiceRecord, ok: boolean,
    code?: number, caller?: ServiceCaller, detail?: string): void {
    this.auditLog.push({ action, serviceName: record.plugin.name, ok, code, detail,
      callerSids: caller ? [...caller.tokenSids] : undefined });
    if (this.auditLog.length > 200) this.auditLog.splice(0, this.auditLog.length - 200);
  }

  async start(name: string, options: { caller?: ServiceCaller } = {}): Promise<ServiceView> {
    return this.startInternal(name, new Set(), options.caller);
  }

  async stop(name: string, options: { force?: boolean; caller?: ServiceCaller } = {}): Promise<ServiceView> {
    return this.stopInternal(name, options, new Set());
  }

  async restart(name: string, options: { force?: boolean; caller?: ServiceCaller } = {}): Promise<ServiceView> {
    const record = this.requireRecord(name);
    // Both rights are checked before anything stops, so a caller who
    // may stop but not start cannot leave the service down.
    if (record.status === 'running')
      this.authorize(record, 'stop', options.caller, 'stop');
    this.authorize(record, 'start', options.caller, 'start');
    if (record.status === 'running') {
      await this.stop(record.plugin.name, { force: options.force, caller: options.caller });
    }
    return this.start(record.plugin.name, { caller: options.caller });
  }

  /**
   * Called by MachineKernel.boot(): starts all services whose startupType === 'auto'
   * in dependency order.
   */
  async startAutoServices(): Promise<void> {
    for (const record of this.records.values()) {
      if (record.startupType === 'auto' && record.status !== 'running') {
        await this.start(record.plugin.name);
      }
    }
  }

  /**
   * Called by MachineKernel.shutdown(): force-stops all running services in reverse
   * dependency order and resets volatile runtime status to stopped.
   */
  async stopAllServices(): Promise<void> {
    const running = [...this.records.values()].filter(
      r => r.status === 'running' || r.status === 'starting'
    );
    for (const record of running) {
      if (record.status === 'running' || record.status === 'starting') {
        await this.stop(record.plugin.name, { force: true });
      }
    }
    for (const record of this.records.values()) {
      record.status = 'stopped';
      record.lastError = null;
      record.startedAt = null;
    }
  }

  /**
   * Exports ONLY persistent service configuration (startupType and,
   * when sdset changed it, the service-object security descriptor).
   * Volatile runtime state (running/stopped/failed) is intentionally excluded.
   */
  exportPersistentState(): Record<string, PersistedServiceConfig> {
    const out: Record<string, PersistedServiceConfig> = {};
    for (const [key, override] of this.persistedOverrides.entries()) {
      out[key] = { startupType: override.startupType, delayedAutoStart: override.delayedAutoStart,
        ...(override.securityDescriptor
          ? { securityDescriptor: cloneDescriptor(override.securityDescriptor) } : {}) };
    }
    for (const record of this.records.values()) {
      const descriptor = descriptorEquals(record.securityDescriptor, this.pluginDescriptor(record.plugin))
        ? undefined : cloneDescriptor(record.securityDescriptor);
      out[record.plugin.name.toLowerCase()] = {
        startupType: record.startupType, delayedAutoStart: record.delayedAutoStart,
        ...(descriptor ? { securityDescriptor: descriptor } : {})
      };
    }
    return out;
  }

  importPersistentState(state: Record<string, PersistedServiceConfig>): void {
    this.persistedOverrides.clear();
    for (const [rawKey, config] of Object.entries(state)) {
      const key = rawKey.trim().toLowerCase();
      if (!key) continue;
      this.persistedOverrides.set(key, { startupType: config.startupType,
        delayedAutoStart: config.delayedAutoStart,
        ...(config.securityDescriptor
          ? { securityDescriptor: cloneDescriptor(config.securityDescriptor) } : {}) });
      const record = this.records.get(key);
      if (record) {
        record.startupType = config.startupType;
        record.delayedAutoStart = config.delayedAutoStart ?? record.delayedAutoStart;
        // Absent descriptor in the save means the plugin default
        // (older saves carry none); it is not migrated or invented.
        record.securityDescriptor = config.securityDescriptor
          ? cloneDescriptor(config.securityDescriptor)
          : this.pluginDescriptor(record.plugin);
      }
    }
  }

  private async startInternal(name: string, visiting: Set<string>, caller?: ServiceCaller): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    // Access check first: a caller without SERVICE_START gets 5 even
    // when the service is already running or disabled, never the
    // state error (1056/1058) that would leak past the DACL.
    this.authorize(record, 'start', caller, 'start');
    if (record.status === 'running') {
      if (caller) {
        this.audit('start', record, false, 1056, caller);
        throw new ServiceError(1056, 'An instance of the service is already running.');
      }
      return this.toView(record);
    }
    if (record.startupType === 'disabled') {
      this.audit('start', record, false, 1058, caller);
      throw new ServiceError(1058,
        `1058: The service cannot be started, either because it is disabled or because it has no enabled devices associated with it.`);
    }
    if (visiting.has(key)) {
      throw new Error(`Circular service dependency detected involving "${record.plugin.name}".`);
    }
    visiting.add(key);

    // Ensure dependencies are started first
    for (const depName of record.plugin.dependsOn ?? []) {
      const dep = this.records.get(depName.trim().toLowerCase());
      if (!dep) {
        throw new Error(
          `Cannot start service "${record.plugin.name}": missing dependency service "${depName}".`
        );
      }
      if (dep.status !== 'running') {
        // SCM starts dependencies itself; the caller's SERVICE_START
        // is checked on the named service only.
        await this.startInternal(dep.plugin.name, visiting, undefined);
      }
    }

    record.status = 'starting';
    record.lastError = null;
    this.emitStatus(record);

    const ctx: ServiceLifecycleContext = {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      ports: this.ports,
      extensionState: this.extensionStateReader
    };

    try {
      if (record.plugin.onStart) {
        await record.plugin.onStart(ctx);
      }
      const declarations = typeof record.plugin.ports === 'function'
        ? record.plugin.ports(ctx)
        : (record.plugin.ports ?? []);
      for (const decl of declarations) {
        this.ports.bind(
          {
            protocol: decl.protocol,
            port: decl.port,
            address: decl.address,
            serviceName: record.plugin.name,
            description: decl.description
          },
          decl.handler
        );
      }
      record.status = 'running';
      this.audit('start', record, true, undefined, caller);
      record.startedAt = Date.now();
      record.lastError = null;
      this.emitStatus(record);
      return this.toView(record);
    } catch (err) {
      // Roll back any partially bound ports and invoke onStop best-effort
      this.ports.unbindByService(record.plugin.name);
      record.status = 'failed';
      record.startedAt = null;
      record.lastError = err instanceof Error ? err.message : String(err);
      this.emitStatus(record);
      throw err;
    } finally {
      visiting.delete(key);
    }
  }

  private async stopInternal(
    name: string,
    options: { force?: boolean; caller?: ServiceCaller },
    visiting: Set<string>
  ): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    // Access check before state errors (1062/1052/1051), as in start.
    this.authorize(record, 'stop', options.caller, 'stop');
    if (record.status === 'stopped') {
      if (options.caller) {
        this.audit('stop', record, false, 1062, options.caller);
        throw new ServiceError(1062, 'The service has not been started.');
      }
      return this.toView(record);
    }
    if (record.plugin.unstoppable && !options.force) {
      this.audit('stop', record, false, 1052, options.caller);
      throw new ServiceError(1052, 'The requested control is not valid for this service.');
    }
    const runningDependents = this.findDependents(record.plugin.name)
      .filter(d => d.status === 'running' || d.status === 'starting');
    if (runningDependents.length && !options.force) {
      this.audit('stop', record, false, 1051, options.caller);
      throw new ServiceError(1051,
        'A stop control has been sent to a service that other running services are dependent on.');
    }
    if (visiting.has(key)) {
      return this.toView(record);
    }
    visiting.add(key);

    // Stop running dependents first
    for (const dependent of this.findDependents(record.plugin.name)) {
      if (dependent.status === 'running' || dependent.status === 'starting') {
        await this.stopInternal(dependent.plugin.name, options, visiting);
      }
    }

    record.status = 'stopping';
    this.emitStatus(record);

    const ctx: ServiceLifecycleContext = {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      ports: this.ports,
      extensionState: this.extensionStateReader
    };

    try {
      if (record.plugin.onStop) {
        await record.plugin.onStop(ctx);
      }
    } finally {
      // Always release ports even if onStop threw
      this.ports.unbindByService(record.plugin.name);
      record.status = 'stopped';
      this.audit('stop', record, true, undefined, options.caller);
      record.startedAt = null;
      this.emitStatus(record);
      visiting.delete(key);
    }

    return this.toView(record);
  }

  private findDependents(serviceName: string): InternalServiceRecord[] {
    const target = serviceName.toLowerCase();
    const result: InternalServiceRecord[] = [];
    for (const record of this.records.values()) {
      const deps = record.plugin.dependsOn ?? [];
      if (deps.some(d => d.trim().toLowerCase() === target)) {
        result.push(record);
      }
    }
    return result;
  }

  private requireRecord(name: string): InternalServiceRecord {
    const record = this.records.get(name.trim().toLowerCase());
    if (!record) {
      throw new Error(`Service "${name}" is not registered on machine "${this.machineId}".`);
    }
    return record;
  }

  private emitStatus(record: InternalServiceRecord): void {
    this.events.emit('services:changed', {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      status: record.status,
      startupType: record.startupType,
      error: record.lastError ?? undefined
    });
  }

  private toView(record: InternalServiceRecord): ServiceView {
    return {
      name: record.plugin.name,
      displayName: record.plugin.displayName,
      description: record.plugin.description ?? '',
      roleId: record.plugin.roleId ?? null,
      startupType: record.startupType,
      delayedAutoStart: record.delayedAutoStart,
      logonAccount: record.plugin.logonAccount ?? 'LocalSystem',
      binaryPath: record.plugin.binaryPath ?? '',
      serviceType: record.plugin.serviceType ?? 'own',
      securityDescriptor: cloneDescriptor(record.securityDescriptor),
      status: record.status,
      dependsOn: [...(record.plugin.dependsOn ?? [])],
      dependents: this.findDependents(record.plugin.name).map(d => d.plugin.name),
      unstoppable: Boolean(record.plugin.unstoppable),
      lastError: record.lastError,
      startedAt: record.startedAt
    };
  }
}
