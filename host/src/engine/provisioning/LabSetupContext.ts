import type { LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault } from '../../storage/SecretVault';
import { KerberosKeyVault } from '../../storage/KerberosKeyVault';
import { MachineTrustVault } from '../../storage/MachineTrustVault';
import { MachineStateEngine, buildMachineProjection, type MachineStateProjection } from '../machine/MachineStateEngine';
import { NetworkEngine } from '../network/NetworkEngine';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { DomainJoinEngine } from '../directory/DomainJoinEngine';
import { ProtocolServiceEngine } from '../protocol/ProtocolServiceEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { RpcEndpointRegistry, RpcEngine } from '../protocol/RpcEngine';
import { registerDirectoryNetlogonEndpoint } from '../protocol/NetlogonRpcEngine';
import { KerberosKdcEngine } from '../protocol/KerberosKdcEngine';
import { stringValue, integerValue } from '../directory/DirectoryObjects';

const NETLOGON_RPC_PORT = 49160;

/**
 * In-memory repository over an unpublished draft LabRecord. Real engines
 * mutate the draft through the exact same getLab/mutateLab contract they use
 * against IndexedDB, so headless setup exercises production code paths.
 */
class DraftLabRepository {
  lab: LabRecord;
  constructor(lab: LabRecord) { this.lab = lab; }
  async getLab(labId: string): Promise<LabRecord> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found: ' + labId);
    return structuredClone(this.lab);
  }
  async getSnapshot(labId: string, machineId: string) {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found: ' + labId);
    const machine = this.lab.blueprint.machines[machineId];
    if (!machine) return null;
    return {
      machineId, providerId: 'winlab' as const, schemaVersion: 1 as const, revision: 1,
      capturedAt: Date.now(),
      data: { meta: {}, system: { computerName: machine.displayName } }
    };
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found: ' + labId);
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}

export interface LabSetupVaults {
  secretVault?: SecretVault;
  kerberosKeyVault?: KerberosKeyVault;
  machineTrustVault?: MachineTrustVault;
}

export interface SetupMachineOptions {
  computerName?: string;
  ip?: string;
  prefixLength?: number;
  dns?: string[];
  roles?: string[];
  services?: Record<string, 'running' | 'stopped'>;
  powerOn?: boolean;
}

export interface PromoteFirstDcOptions {
  domainDnsName: string;
  netbiosName: string;
  dsrmPassword: string;
  /** Domain Administrator password; required later for join/user operations. */
  adminPassword?: string;
}

export interface JoinMemberOptions {
  domainDnsName: string;
  dcMachineId: string;
  username?: string;
  password?: string;
}

export class LabSetupError extends Error {
  readonly operation: string;
  readonly engineError: unknown;
  constructor(operation: string, engineError: unknown) {
    super(`${operation} failed: ${JSON.stringify(engineError)}`);
    this.name = 'LabSetupError';
    this.operation = operation;
    this.engineError = engineError;
  }
}

function unwrap<T extends { ok: boolean }>(result: T, operation: string): T {
  if (!result.ok) throw new LabSetupError(operation, (result as { error?: unknown }).error ?? result);
  return result;
}

/**
 * Code-first headless lab setup. Wraps the real Host engines
 * (MachineState, Directory, DomainJoin, Network, Protocol, Kerberos)
 * over a draft LabRecord so a lab baseline can be built entirely in
 * Host memory before any Guest iframe mounts.
 */
export class LabSetupContext {
  readonly repository: DraftLabRepository;
  readonly machineStateEngine: MachineStateEngine;
  readonly networkEngine: NetworkEngine;
  readonly directoryEngine: DirectoryEngine;
  readonly authenticationEngine: DirectoryAuthenticationEngine;
  readonly protocolServiceEngine: ProtocolServiceEngine;
  readonly domainJoinEngine: DomainJoinEngine;
  readonly kerberosKdcEngine: KerberosKdcEngine;
  private readonly rpcRegistry = new RpcEndpointRegistry();
  private readonly rpcEngine: RpcEngine;
  private readonly machineTrustVault: MachineTrustVault;
  private readonly now: () => number;
  private adminCredentials: { username: string; password: string } | null = null;
  private dcMachineId: string | null = null;

  constructor(lab: LabRecord, vaults: LabSetupVaults = {}, now: () => number = () => Date.now()) {
    this.now = now;
    this.repository = new DraftLabRepository(lab);
    const repo = this.repository as unknown as LabRepository;
    const secretVault = vaults.secretVault ?? new SecretVault();
    const kerberosKeyVault = vaults.kerberosKeyVault ?? new KerberosKeyVault();
    this.machineTrustVault = vaults.machineTrustVault ?? new MachineTrustVault();
    this.machineStateEngine = new MachineStateEngine(repo, now);
    this.networkEngine = new NetworkEngine(repo, now);
    this.directoryEngine = new DirectoryEngine(repo, secretVault, now);
    this.authenticationEngine = new DirectoryAuthenticationEngine(
      repo, secretVault, now, undefined, kerberosKeyVault);
    this.protocolServiceEngine = new ProtocolServiceEngine(repo, this.networkEngine, now);
    const locator = new CldapDcLocator(
      new DcLocatorEngine(this.protocolServiceEngine),
      new CldapEngine(repo, this.networkEngine));
    this.domainJoinEngine = new DomainJoinEngine(
      repo, locator, this.authenticationEngine, this.machineTrustVault, now);
    this.kerberosKdcEngine = new KerberosKdcEngine(
      repo, this.networkEngine, kerberosKeyVault, now, undefined, this.machineTrustVault);
    this.rpcEngine = new RpcEngine(this.networkEngine, this.rpcRegistry);
  }

  get lab(): LabRecord { return this.repository.lab; }
  get labId(): string { return this.repository.lab.metadata.id; }
  runtimeId(machineId: string): string { return `headless-${machineId}`; }

  projection(machineId: string): MachineStateProjection {
    return buildMachineProjection(this.lab, machineId);
  }

  private async ensureRunning(machineId: string): Promise<void> {
    await this.repository.mutateLab(this.labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error('Machine not found: ' + machineId);
      runtime.powerState = 'running';
      runtime.bootState = 'ready';
      const caps = lab.runtimeState.machineCapabilities[machineId] ?? {
        machineId, runtimeId: this.runtimeId(machineId), providerId: 'winlab',
        revision: 0, capturedAt: this.now(), installedRoles: [], windowsServices: {}
      };
      caps.runtimeId = this.runtimeId(machineId);
      lab.runtimeState.machineCapabilities[machineId] = caps;
      return { value: null, changed: true };
    });
  }

  async setupMachine(machineId: string, options: SetupMachineOptions = {}): Promise<MachineStateProjection> {
    if (options.powerOn !== false) await this.ensureRunning(machineId);
    if (options.computerName) {
      await this.machineStateEngine.renameComputer(this.labId, machineId, options.computerName);
    }
    if (options.ip || options.dns) {
      await this.machineStateEngine.configureNic(this.labId, machineId, {
        ...(options.ip ? { ip: options.ip, prefixLength: options.prefixLength ?? 24, dhcp: false } : {}),
        ...(options.dns ? { dnsServers: options.dns } : {})
      });
    }
    if (options.roles?.length) {
      await this.machineStateEngine.installRoles(this.labId, machineId, options.roles);
    }
    for (const [service, status] of Object.entries(options.services ?? {})) {
      await this.machineStateEngine.setServiceState(this.labId, machineId, service, status);
    }
    return this.projection(machineId);
  }

  async promoteFirstDC(machineId: string, options: PromoteFirstDcOptions) {
    await this.ensureRunning(machineId);
    await this.machineStateEngine.installRoles(this.labId, machineId, ['AD-Domain-Services', 'DNS']);
    const runtimeId = this.runtimeId(machineId);
    unwrap(await this.directoryEngine.execute(this.labId, machineId, runtimeId, 'forest.bootstrap', {
      domainDnsName: options.domainDnsName,
      netbiosName: options.netbiosName,
      dsrmPassword: options.dsrmPassword
    }), 'forest.bootstrap');
    for (const service of ['NTDS', 'DNS', 'Netlogon', 'Kdc']) {
      await this.machineStateEngine.setServiceState(this.labId, machineId, service, 'running');
    }
    const dc = Object.values(this.lab.runtimeState.domainControllers)
      .find(entry => entry.machineId === machineId);
    if (!dc) throw new Error('Domain controller record missing after bootstrap: ' + machineId);
    unwrap(await this.directoryEngine.execute(this.labId, machineId, runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }), 'dc.activate');
    unwrap(await this.protocolServiceEngine.manageDns(
      this.labId, machineId, 'dns.service.sync', undefined, { installed: true, status: 'running' }),
      'dns.service.sync');
    unwrap(await this.directoryEngine.execute(this.labId, machineId, runtimeId, 'dc.dns.register', {
      domainControllerId: dc.id,
      expectedRevision: this.lab.runtimeState.directoryRevision
    }), 'dc.dns.register');
    if (options.adminPassword) {
      unwrap(await this.authenticationEngine.setPassword(
        this.labId, machineId, runtimeId, undefined, options.adminPassword,
        this.lab.runtimeState.directoryRevision), 'set Administrator password');
      this.adminCredentials = {
        username: `${options.netbiosName}\\Administrator`, password: options.adminPassword
      };
    }
    this.dcMachineId = machineId;
    return { domainControllerId: dc.id, projection: this.projection(machineId) };
  }

  async joinMember(machineId: string, options: JoinMemberOptions) {
    await this.ensureRunning(machineId);
    const username = options.username ?? this.adminCredentials?.username;
    const password = options.password ?? this.adminCredentials?.password;
    if (!username || !password) {
      throw new Error('joinMember requires admin credentials (promoteFirstDC adminPassword or explicit username/password).');
    }
    const domain = Object.values(this.lab.runtimeState.domains)
      .find(entry => entry.dnsName.toLowerCase() === options.domainDnsName.toLowerCase());
    if (!domain) throw new Error('Domain not found: ' + options.domainDnsName);
    const dc = Object.values(this.lab.runtimeState.domainControllers)
      .find(entry => entry.machineId === options.dcMachineId && entry.promotionState === 'active');
    if (!dc) throw new Error('Active DC not found on machine: ' + options.dcMachineId);
    const runtimeId = this.runtimeId(machineId);
    const args = {
      domainDnsName: domain.dnsName, expectedDomainGuid: domain.domainGuid,
      username, password
    };
    unwrap(await this.domainJoinEngine.prepare(this.labId, machineId, runtimeId, {
      ...args, expectedRevision: this.lab.runtimeState.directoryRevision
    }), 'domain join prepare');
    const nic = Object.values(this.lab.runtimeState.machineNetworks[options.dcMachineId].interfaces)
      .find(entry => entry.adminState === 'up' && entry.addresses.length > 0);
    const address = nic?.addresses[0]?.address;
    if (!nic || !address) throw new Error('DC has no usable NIC address: ' + options.dcMachineId);
    const unregister = await registerDirectoryNetlogonEndpoint(
      this.rpcRegistry, this.repository as unknown as LabRepository, this.machineTrustVault, {
        labId: this.labId, domainControllerId: dc.id, machineId: options.dcMachineId,
        interfaceId: nic.interfaceId, address, port: NETLOGON_RPC_PORT
      }, this.now);
    try {
      unwrap(await this.domainJoinEngine.join(
        this.rpcEngine, NETLOGON_RPC_PORT, this.labId, machineId, runtimeId, {
          ...args, expectedRevision: this.lab.runtimeState.directoryRevision
        }), 'domain join');
    } finally {
      unregister();
    }
    return this.projection(machineId);
  }

  private adminSessionId: string | null = null;

  /** Real Administrator authentication session for privileged provisioning writes. */
  private async adminSession(dcMachineId: string): Promise<string> {
    if (this.adminSessionId) return this.adminSessionId;
    if (!this.adminCredentials) {
      throw new Error('Privileged provisioning requires admin credentials (promoteFirstDC adminPassword).');
    }
    const result = await this.authenticationEngine.authenticate(
      this.labId, dcMachineId, this.runtimeId(dcMachineId),
      this.adminCredentials.username, this.adminCredentials.password);
    if (!result.ok) throw new LabSetupError('Administrator authenticate', result);
    this.adminSessionId = result.session.sessionId;
    return result.session.sessionId;
  }

  private domainContext(domainDnsName?: string) {
    const domain = domainDnsName
      ? Object.values(this.lab.runtimeState.domains)
          .find(entry => entry.dnsName.toLowerCase() === domainDnsName.toLowerCase())
      : Object.values(this.lab.runtimeState.domains)[0];
    if (!domain) throw new Error('Domain not found: ' + (domainDnsName ?? '(any)'));
    const dc = Object.values(this.lab.runtimeState.domainControllers)
      .find(entry => entry.domainId === domain.id && entry.promotionState === 'active');
    if (!dc) throw new Error('Active DC not found for domain: ' + domain.dnsName);
    return { domain, dc };
  }

  private findObject(samAccountName: string, domainDnsName?: string) {
    const { domain } = this.domainContext(domainDnsName);
    const replica = Object.values(this.lab.runtimeState.directoryReplicas)
      .find(entry => entry.partitionId === domain.namingContextPartitionId);
    const object = replica && Object.values(replica.objects).find(entry =>
      entry.lifecycle === 'live'
      && entry.attributes.sAMAccountName?.some(value => String(value.value).toLowerCase() === samAccountName.toLowerCase()));
    if (!object) throw new Error('Directory object not found: ' + samAccountName);
    return object;
  }

  async createDomainUser(options: {
    samAccountName: string;
    password: string;
    displayName?: string;
    userPrincipalName?: string;
    domainDnsName?: string;
    parentObjectId?: string;
  }) {
    const { domain, dc } = this.domainContext(options.domainDnsName);
    const replica = Object.values(this.lab.runtimeState.directoryReplicas)
      .find(entry => entry.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(entry =>
      entry.lifecycle === 'live' && entry.rdnValue.toLowerCase() === 'users');
    const parentObjectId = options.parentObjectId ?? users?.id ?? domain.rootObjectId;
    const created = unwrap(await this.directoryEngine.execute(
      this.labId, dc.machineId, this.runtimeId(dc.machineId), 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass: 'user',
        rdnValue: options.displayName ?? options.samAccountName,
        attributes: {
          sAMAccountName: stringValue(options.samAccountName),
          userPrincipalName: stringValue(options.userPrincipalName ?? `${options.samAccountName}@${domain.dnsName}`),
          ...(options.displayName ? { displayName: stringValue(options.displayName) } : {}),
          userAccountControl: integerValue(512)
        },
        expectedRevision: this.lab.runtimeState.directoryRevision
      }), 'object.create user') as { result?: { objectId?: string; object?: { id: string } } };
    const objectId = created.result?.objectId ?? created.result?.object?.id
      ?? this.findObject(options.samAccountName, options.domainDnsName).id;
    unwrap(await this.authenticationEngine.resetPassword(
      this.labId, dc.machineId, this.runtimeId(dc.machineId),
      await this.adminSession(dc.machineId), objectId, options.password,
      this.lab.runtimeState.directoryRevision), 'reset user password');
    return this.findObject(options.samAccountName, options.domainDnsName);
  }

  async addGroupMember(groupSamAccountName: string, memberSamAccountName: string, domainDnsName?: string) {
    const { dc } = this.domainContext(domainDnsName);
    const group = this.findObject(groupSamAccountName, domainDnsName);
    const member = this.findObject(memberSamAccountName, domainDnsName);
    return unwrap(await this.directoryEngine.execute(
      this.labId, dc.machineId, this.runtimeId(dc.machineId), 'group.member.add', {
        groupId: group.id, memberId: member.id,
        expectedRevision: this.lab.runtimeState.directoryRevision
      }), 'group.member.add');
  }

  async setSpn(samAccountName: string, spns: string[], domainDnsName?: string) {
    const { dc } = this.domainContext(domainDnsName);
    const object = this.findObject(samAccountName, domainDnsName);
    return unwrap(await this.directoryEngine.execute(
      this.labId, dc.machineId, this.runtimeId(dc.machineId), 'object.update', {
        objectId: object.id,
        attributes: { servicePrincipalName: spns.flatMap(spn => stringValue(spn)) },
        expectedRevision: this.lab.runtimeState.directoryRevision
      }), 'object.update servicePrincipalName');
  }

  async configureDelegation(samAccountName: string, options: {
    /** Constrained delegation targets (msDS-AllowedToDelegateTo). */
    allowedToDelegateTo?: string[];
    /** Protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION). */
    protocolTransition?: boolean;
    /** Unconstrained delegation (TRUSTED_FOR_DELEGATION). */
    unconstrained?: boolean;
    /** RBCD security descriptor (SDDL) on the target account. */
    allowedToActOnBehalfOfOtherIdentity?: string;
    domainDnsName?: string;
  }) {
    const { dc } = this.domainContext(options.domainDnsName);
    const object = this.findObject(samAccountName, options.domainDnsName);
    const attributes: Record<string, unknown> = {};
    if (options.allowedToDelegateTo) {
      attributes['msDS-AllowedToDelegateTo'] = options.allowedToDelegateTo.flatMap(v => stringValue(v));
    }
    if (options.allowedToActOnBehalfOfOtherIdentity) {
      attributes['msDS-AllowedToActOnBehalfOfOtherIdentity'] =
        stringValue(options.allowedToActOnBehalfOfOtherIdentity);
    }
    if (options.protocolTransition || options.unconstrained) {
      const current = Number(object.attributes.userAccountControl?.[0]?.value ?? 512);
      let uac = current;
      if (options.unconstrained) uac |= 0x80000;
      if (options.protocolTransition) uac |= 0x1000000;
      attributes.userAccountControl = integerValue(uac);
    }
    if (Object.keys(attributes).length === 0) throw new Error('configureDelegation requires at least one option.');
    return unwrap(await this.directoryEngine.execute(
      this.labId, dc.machineId, this.runtimeId(dc.machineId), 'object.update', {
        objectId: object.id, attributes,
        expectedRevision: this.lab.runtimeState.directoryRevision
      }), 'object.update delegation');
  }
}

export type LabSetupRun = (ctx: LabSetupContext) => Promise<void> | void;
