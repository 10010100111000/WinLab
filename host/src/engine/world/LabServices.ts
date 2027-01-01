import { cachedInteractiveLogon } from '../security/CachedInteractiveLogon';
import { InteractiveLogonPolicy } from '../security/InteractiveLogonPolicy';
import { LsaProvider } from '../lsa/LsaProvider';
import type { LabPackageSpec } from '../../labs/schema';
import type { LabRepository } from '../../storage/LabRepository';
import { SecretVault } from '../../storage/SecretVault';
import { KerberosKeyVault, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { MachineTrustVault } from '../../storage/MachineTrustVault';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { DomainJoinEngine } from '../directory/DomainJoinEngine';
import { NetworkEngine } from '../network/NetworkEngine';
import { DnsServiceEngine } from '../protocol/DnsServiceEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { RpcEndpointRegistry, RpcEngine } from '../protocol/RpcEngine';
import { LdapServiceEngine, type LdapBoundConnection } from '../protocol/LdapServiceEngine';
import { KerberosKdcEngine } from '../protocol/KerberosKdcEngine';
import { KerberosApEngine } from '../protocol/KerberosApEngine';
import { KerberosTicketCacheService } from '../protocol/KerberosTicketCacheService';
import { DrsuapiClientService } from '../protocol/DrsuapiClientService';
import { HttpServiceEngine } from '../protocol/HttpServiceEngine';
import { SmbServiceEngine } from '../protocol/SmbServiceEngine';
import { DhcpServiceEngine } from '../protocol/DhcpServiceEngine';
import { WorkgroupSmbEngine } from '../protocol/WorkgroupSmbEngine';
import { LsassSessionEngine, type LsassAuthPackage } from '../security/LsassSessionEngine';
import { AppInfoService } from '../security/AppInfoService';
import { UacPolicyAuthority } from '../security/UacPolicy';
import { MachineStateEngine } from '../machine/MachineStateEngine';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { InteractiveLogonEngine } from '../security/InteractiveLogonEngine';
import { handleAuthEngineRequest } from '../security/AuthRequestDispatcher';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import type { MachineKernel } from '../machine/MachineKernel';
import type { LabWorld } from './LabWorld';
import { projectLiveMachineFacts } from './projectLiveMachineFacts';
import { NETLOGON_RPC_PORT, registerDirectoryNetlogonEndpoint } from '../protocol/NetlogonRpcEngine';
import { handleDirectoryEngineRequest } from './handlers/directoryHandler';
import { handleMachineEngineRequest } from './handlers/machineHandler';
import { handleProtocolEngineRequest } from './handlers/protocolHandler';
import { handleSecurityEngineRequest } from './handlers/securityHandler';
import type { RuntimeEngineRequest, RuntimeHandlerContext } from './handlers/RuntimeHandlerContext';

interface PerMachineSessionState {
  authSessionId: string | null;
  ldapConnection: LdapBoundConnection | null;
}

type DomainRequest = Omit<RuntimeEngineRequest, 'engine'>;
type GuestReply = Promise<Record<string, unknown>>;
export type GuestMachineClient = Readonly<Record<RuntimeEngineRequest['engine'], (request: DomainRequest) => GuestReply>>;

type GuestHandler = (ctx: RuntimeHandlerContext, request: RuntimeEngineRequest) => Promise<boolean>;

/** Owns lab services and issues clients that are bound to one local MachineKernel. */
export class LabServices {
  readonly world: LabWorld;
  readonly repository: LabRepository;
  readonly secretVault: SecretVault;
  readonly kerberosKeyVault: KerberosKeyVault;
  readonly machineTrustVault: MachineTrustVault;
  readonly lsassSessionEngine: LsassSessionEngine;
  readonly machineStateEngine: MachineStateEngine;
  readonly machineSamEngine: MachineSamEngine;
  readonly interactiveLogonEngine: InteractiveLogonEngine;
  readonly networkEngine: NetworkEngine;
  readonly directoryEngine: DirectoryEngine;
  readonly authenticationEngine: DirectoryAuthenticationEngine;
  readonly kerberosKdcEngine: KerberosKdcEngine;
  readonly kerberosApEngine: KerberosApEngine;
  readonly dnsServiceEngine: DnsServiceEngine;
  readonly ldapServiceEngine: LdapServiceEngine;
  readonly dcLocatorEngine: DcLocatorEngine;
  readonly cldapLocator: CldapDcLocator;
  readonly rpcEndpointRegistry: RpcEndpointRegistry;
  readonly rpcEngine: RpcEngine;
  readonly domainJoinEngine: DomainJoinEngine;
  readonly kerberosTicketCacheService: KerberosTicketCacheService;
  readonly drsuapiClientService: DrsuapiClientService;
  readonly httpServiceEngine: HttpServiceEngine;
  readonly smbServiceEngine: SmbServiceEngine;
  readonly dhcpServiceEngine: DhcpServiceEngine;
  readonly workgroupSmbEngine: WorkgroupSmbEngine;
  readonly uacPolicyAuthority: UacPolicyAuthority;
  readonly appInfo: AppInfoService;

  private readonly sessions = new Map<string, PerMachineSessionState>();
  private readonly readyPromise: Promise<void>;
  private requestCounter = 0;
  private readonly netlogonEndpoints = new Map<string, () => void>();
  private netlogonRegistration = Promise.resolve();

  constructor(world: LabWorld, repository: LabRepository, spec?: LabPackageSpec) {
    this.world = world;
    this.repository = repository;
    repository.setRuntimeProjection(world.id, lab => projectLiveMachineFacts(world, lab));
    const computerName = (machineId: string) => world.getMachine(machineId)?.identity.computerName;
    this.secretVault = new SecretVault();
    this.kerberosKeyVault = new KerberosKeyVault();
    this.machineTrustVault = new MachineTrustVault();
    // Account policy and user rights are owned by each machine's SECURITY
    // container; a fresh provider per read can never serve a stale hive.
    const lsa = (id: string) => new LsaProvider(world.requireMachine(id));
    const logonPolicy = new InteractiveLogonPolicy(id => lsa(id).userRights());
    // UAC policy is read by the host from each machine's registry
    // Policies\System key; capture the boot-effective EnableLUA now so
    // a later registry change reports rebootRequired instead of
    // applying silently.
    this.uacPolicyAuthority = new UacPolicyAuthority();
    for (const machine of world.listMachines()) this.uacPolicyAuthority.snapshot(machine);
    world.on('machine:added', ({ machineId }) => {
      const machine = world.getMachine(machineId);
      if (machine) this.uacPolicyAuthority.snapshot(machine);
    });
    this.lsassSessionEngine = new LsassSessionEngine(Date.now, logonPolicy, ({ machineId }) => {
      const machine = world.requireMachine(machineId);
      return { rights: new LsaProvider(machine).userRights(),
        ...this.uacPolicyAuthority.tokenPolicy(machine) };
    });
    this.machineStateEngine = new MachineStateEngine(repository);
    this.machineSamEngine = new MachineSamEngine(repository, this.secretVault, this.lsassSessionEngine, {
      now: id => world.requireMachine(id).clock.now().getTime(),
      policy: id => lsa(id).accountPolicy(),
      machine: id => world.getMachine(id)
    });
    // AppInfo coordinates elevation; credential prompts verify through
    // the local SAM authority and never store the password.
    this.appInfo = new AppInfoService({
      lsass: this.lsassSessionEngine,
      policyAuthority: this.uacPolicyAuthority,
      machine: id => world.getMachine(id),
      verifyCredentials: async (labId, machineId, username, password) => {
        const result = await this.machineSamEngine.verifyPrincipal(labId, machineId, username, password);
        return result.ok ? result.principal : null;
      }
    });
    this.networkEngine = new NetworkEngine(repository, undefined, world.network);
    this.directoryEngine = new DirectoryEngine(repository, this.secretVault);
    this.authenticationEngine = new DirectoryAuthenticationEngine(
      repository,
      this.secretVault,
      undefined,
      undefined,
      this.kerberosKeyVault
    );
    this.kerberosKdcEngine = new KerberosKdcEngine(
      repository,
      this.networkEngine,
      this.kerberosKeyVault,
      undefined,
      undefined,
      this.machineTrustVault
    );
    this.kerberosApEngine = new KerberosApEngine(repository, this.kerberosKeyVault);
    this.dnsServiceEngine = new DnsServiceEngine(repository, this.networkEngine);
    this.ldapServiceEngine = new LdapServiceEngine(
      repository,
      this.networkEngine,
      this.directoryEngine,
      this.authenticationEngine,
      undefined,
      { kerberosAp: this.kerberosApEngine }
    );
    this.dcLocatorEngine = new DcLocatorEngine(this.dnsServiceEngine);
    this.cldapLocator = new CldapDcLocator(
      this.dcLocatorEngine,
      new CldapEngine(repository, this.networkEngine)
    );
    this.rpcEndpointRegistry = new RpcEndpointRegistry();
    this.rpcEngine = new RpcEngine(this.networkEngine, this.rpcEndpointRegistry);
    this.domainJoinEngine = new DomainJoinEngine(
      repository,
      this.cldapLocator,
      this.authenticationEngine,
      this.machineTrustVault,
      undefined,
      computerName
    );
    this.kerberosTicketCacheService = new KerberosTicketCacheService(
      repository,
      this.cldapLocator,
      this.kerberosKdcEngine
    );
    this.interactiveLogonEngine = new InteractiveLogonEngine(
      this.machineStateEngine,
      this.machineSamEngine,
      this.kerberosTicketCacheService,
      this.lsassSessionEngine,
      this.authenticationEngine
    );
    this.drsuapiClientService = new DrsuapiClientService(this.rpcEngine, this.kerberosTicketCacheService);
    this.httpServiceEngine = new HttpServiceEngine(
      repository,
      this.networkEngine,
      this.kerberosApEngine,
      this.kerberosTicketCacheService
    );
    this.smbServiceEngine = new SmbServiceEngine(
      repository,
      this.networkEngine,
      this.kerberosApEngine,
      this.kerberosTicketCacheService,
      this.lsassSessionEngine,
      undefined,
      undefined,
      this.directoryEngine
    );
    this.dhcpServiceEngine = new DhcpServiceEngine(world);
    this.workgroupSmbEngine = new WorkgroupSmbEngine(
      world, world.id, this.machineSamEngine, this.lsassSessionEngine
    );

    const bindings = new Map<string, () => void>();
    const bind = (machine: MachineKernel) => {
      const offVolatile = machine.events.on('volatile:cleared', () => this.clearRuntime(machine.id));
      // Protocol engines own the real port handlers for role services
      // whose plugin declaration is only a listener placeholder: when
      // DHCPServer runs, the DHCP engine answers UDP/67 itself.
      const attachProtocolHandlers = () => {
        if (machine.services.get('DHCPServer')?.status === 'running') {
          this.dhcpServiceEngine.attachServer(machine);
        }
        if (machine.services.get('LanmanServer')?.status === 'running') {
          this.workgroupSmbEngine.attachServer(machine);
        }
      };
      const offServices = machine.events.on('services:changed', attachProtocolHandlers);
      attachProtocolHandlers();
      bindings.set(machine.id, () => { offVolatile(); offServices(); });
    };
    world.listMachines().forEach(bind);
    world.on('machine:added', ({ machineId }) => bind(world.requireMachine(machineId)));
    world.on('machine:removed', ({ machineId }) => {
      bindings.get(machineId)?.();
      bindings.delete(machineId);
      this.clearRuntime(machineId);
    });
    this.readyPromise = this.bootstrapLabRecordAndSam(spec);
  }

  private async bootstrapLabRecordAndSam(spec?: LabPackageSpec): Promise<void> {
    if (!spec) return;
    const existing = await this.repository.getLab(spec.id).catch(() => null);
    if (!existing) {
      const record = buildLabRecordFromSpec(spec);
      await this.repository.saveLab(record);
    }

    // Seed real local SAM accounts and password verifiers into SecretVault for each machine
    for (const machineSpec of spec.topology.machines) {
      const local = spec.credentials.filter(c =>
        !/[\\@]/.test(c.username) &&
        [machineSpec.displayName, machineSpec.id].some(name => name.toLowerCase() === c.machine.toLowerCase())
      );
      const credential = local.find(c => c.administrator) ?? local[0];
      const extraUsers = local.filter(c => c !== credential);
      const presetGroups = (spec.localGroups ?? []).filter(g =>
        [machineSpec.displayName, machineSpec.id].some(name => name.toLowerCase() === g.machine.toLowerCase()));
      await this.machineSamEngine.ensureDefaultSam(spec.id, machineSpec.id, credential, extraUsers, presetGroups);
    }
  }

  async ensureReady(): Promise<void> {
    await this.readyPromise;
  }

  static async clearVaultsForLab(labId: string, current: LabServices | null): Promise<void> {
    await Promise.all([
      (current?.secretVault ?? new SecretVault()).clearLab(labId),
      (current?.kerberosKeyVault ?? new KerberosKeyVault()).clearLab(labId),
      (current?.machineTrustVault ?? new MachineTrustVault()).clearLab(labId)
    ]);
  }

  private ensureNetlogonEndpoints(): Promise<void> {
    const registration = this.netlogonRegistration.then(async () => {
      const lab = await this.repository.getLab(this.world.id);
      const bindings = Object.values(lab.runtimeState.domainControllers)
        .filter(dc => dc.promotionState === 'active' && dc.ntdsServiceState === 'running'
          && lab.runtimeState.machineCapabilities[dc.machineId]?.windowsServices.Netlogon === 'running')
        .flatMap(dc => Object.values(lab.runtimeState.machineNetworks[dc.machineId]?.interfaces ?? {})
          .filter(nic => nic.adminState === 'up')
          .flatMap(nic => nic.addresses.map(({ address }) => ({
            labId: this.world.id, machineId: dc.machineId, domainControllerId: dc.id,
            interfaceId: nic.interfaceId, address, port: NETLOGON_RPC_PORT
          }))));
      const endpointKey = (binding: typeof bindings[number]) =>
        JSON.stringify([binding.domainControllerId, binding.interfaceId, binding.address]);
      const desired = new Set(bindings.map(endpointKey));
      for (const [key, close] of this.netlogonEndpoints) {
        if (desired.has(key)) continue;
        close();
        this.netlogonEndpoints.delete(key);
      }
      for (const binding of bindings) {
        const key = endpointKey(binding);
        if (this.netlogonEndpoints.has(key)) continue;
        const close = await registerDirectoryNetlogonEndpoint(
          this.rpcEndpointRegistry, this.repository, this.machineTrustVault, binding, undefined, undefined,
          machineId => this.world.getMachine(machineId)?.identity.computerName
        );
        this.netlogonEndpoints.set(key, close);
      }
    });
    this.netlogonRegistration = registration.then(() => {}, () => {});
    return registration;
  }

  private getMachineSessionState(machineId: string): PerMachineSessionState {
    let state = this.sessions.get(machineId);
    if (!state) {
      state = { authSessionId: null, ldapConnection: null };
      this.sessions.set(machineId, state);
    }
    return state;
  }

  private clearRuntime(machineId: string): void {
    const runtimeId = `kvm-${machineId}`;
    this.sessions.delete(machineId);
    this.authenticationEngine.revokeRuntime(this.world.id, machineId, runtimeId);
    this.kerberosTicketCacheService.purge(this.world.id, machineId, runtimeId, {});
    this.lsassSessionEngine.clearMachine(this.world.id, machineId);
    this.appInfo.clearMachine(this.world.id, machineId);
    this.uacPolicyAuthority.clear(machineId);
  }

  clientFor(machine: MachineKernel): GuestMachineClient {
    const bootId = machine.bootId;
    const channel = (engine: RuntimeEngineRequest['engine'], handler: GuestHandler) =>
      async (request: DomainRequest) => {
        try {
          return await machine.runGuestRequest(bootId, () => this.runLocalRequest(machine, handler, { ...request, engine }));
        } catch (error) {
          if (!(error instanceof Error) || !('code' in error) || error.code !== 'RuntimeNotReady') throw error;
          return { ok: false, error: { code: error.code, message: error.message } };
        }
      };
    return Object.freeze({
      auth: channel('auth', handleAuthEngineRequest),
      directory: channel('directory', handleDirectoryEngineRequest),
      machine: channel('machine', handleMachineEngineRequest),
      network: channel('network', handleProtocolEngineRequest),
      protocol: channel('protocol', handleProtocolEngineRequest),
      security: channel('security', handleSecurityEngineRequest)
    });
  }

  private async runLocalRequest(machine: MachineKernel, handler: GuestHandler, req: RuntimeEngineRequest): GuestReply {
    await this.readyPromise;
    const machineId = machine.id;
    if (this.world.getMachine(machineId) !== machine || (req.target?.machineId && req.target.machineId !== machineId)) {
      return { ok: false, error: { code: 'InvalidReference', message: 'Remote endpoints must be reached through a protocol client.' } };
    }
    const sessionState = this.getMachineSessionState(machineId);
    const requestId = `req-${++this.requestCounter}`;
    let responsePayload: Record<string, unknown> | undefined;

    const clearLdapConnection = async () => {
      if (sessionState.ldapConnection) {
        try {
          await this.ldapServiceEngine.unbind(
            this.world.id,
            machineId,
            `kvm-${machineId}`,
            sessionState.ldapConnection,
            requestId
          );
        } catch {
          // Connection already closed
        }
        sessionState.ldapConnection = null;
      }
    };

    const resolveDomainKeyVaultScope = async (
      labId: string,
      domainName: string,
      principalSid: string,
      principalName: string
    ): Promise<KerberosKeyScope | undefined> => {
      const lab = await this.repository.getLab(labId).catch(() => null);
      if (!lab) return undefined;
      const lower = domainName.trim().toLowerCase();
      const domain = Object.values(lab.runtimeState.domains).find(
        d => d.dnsName.toLowerCase() === lower || d.netbiosName.toLowerCase() === lower
      );
      if (!domain) return undefined;
      return {
        labId,
        domainId: domain.id,
        principalSid,
        principalName,
        realm: domain.dnsName.toUpperCase(),
        kind: principalName.endsWith('$') ? 'computer' : 'user'
      };
    };

    const stripHostOnlyDirectoryFields = (value: unknown): unknown => {
      if (Array.isArray(value)) return value.map(stripHostOnlyDirectoryFields);
      if (!value || typeof value !== 'object') return value;
      const output: Record<string, unknown> = {};
      for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
        if (key === 'credentialRef' || key === 'dsrmSecretRef' || key === 'machineTrustRef') continue;
        output[key] = stripHostOnlyDirectoryFields(child);
      }
      return output;
    };

    const ctx: RuntimeHandlerContext = {
      identity: {
        labId: this.world.id,
        machineId,
        runtimeId: `kvm-${machineId}`
      },
      cachedInteractiveLogon: async args => cachedInteractiveLogon(machine,
        await this.repository.getLab(this.world.id), this.lsassSessionEngine, args),
      mountedMachineDisplayName: machine?.identity.computerName || machine?.displayName || machineId,
      machine,
      world: this.world,
      requestId,
      requestCorrelationId: requestId,
      repository: this.repository,
      kerberosKeyVault: this.kerberosKeyVault,
      lsassSessionEngine: this.lsassSessionEngine,
      machineStateEngine: this.machineStateEngine,
      machineSamEngine: this.machineSamEngine,
      interactiveLogonEngine: this.interactiveLogonEngine,
      networkEngine: this.networkEngine,
      directoryEngine: this.directoryEngine,
      authenticationEngine: this.authenticationEngine,
      kerberosKdcEngine: this.kerberosKdcEngine,
      kerberosApEngine: this.kerberosApEngine,
      dnsServiceEngine: this.dnsServiceEngine,
      ldapServiceEngine: this.ldapServiceEngine,
      dcLocatorEngine: this.dcLocatorEngine,
      cldapLocator: this.cldapLocator,
      domainJoinEngine: this.domainJoinEngine,
      kerberosTicketCacheService: this.kerberosTicketCacheService,
      drsuapiClientService: this.drsuapiClientService,
      httpServiceEngine: this.httpServiceEngine,
      rpcEngine: this.rpcEngine,
      smbServiceEngine: this.smbServiceEngine,
      dhcpServiceEngine: this.dhcpServiceEngine,
      workgroupSmbEngine: this.workgroupSmbEngine,
      httpFetch: async (args) => {
        const sent = await this.world.network.send(
          machine.id, args.serverAddress, 'tcp', args.port,
          { method: args.method ?? 'GET', path: args.path ?? '/' }
        );
        if (!sent.accepted) {
          return { ok: false, code: sent.code, error: sent.error ?? 'Connection failed.' };
        }
        const response = sent.response as { statusCode?: number; body?: string } | undefined;
        return {
          ok: true,
          statusCode: response?.statusCode ?? 200,
          body: response?.body ?? ''
        };
      },
      sendResponse: payload => {
        responsePayload = payload as Record<string, unknown>;
      },
      getAuthSessionId: () => sessionState.authSessionId,
      setAuthSessionId: id => {
        sessionState.authSessionId = id;
      },
      getLdapConnection: () => sessionState.ldapConnection,
      setLdapConnection: conn => {
        sessionState.ldapConnection = conn;
      },
      clearLdapConnection,
      ensureNetlogonEndpoints: () => this.ensureNetlogonEndpoints(),
      ensureDrsuapiEndpoints: async () => {},
      resolveDomainKeyVaultScope,
      stripHostOnlyDirectoryFields,
      registerDomainLsassSession: (
        labId,
        targetMachineId,
        principalSid,
        principalName,
        domainDnsName,
        _domainNetbiosName,
        tokenSids,
        authPackage: LsassAuthPackage,
        primaryGroupSid?: string
      ) =>
        this.lsassSessionEngine.registerLogonSession({
          labId,
          machineId: targetMachineId,
          username: principalName,
          domain: domainDnsName,
          principalSid,
          tokenSids,
          logonServer: machine?.identity.computerName || targetMachineId,
          authPackage,
          primaryGroupSid,
          logonType: 'Interactive'
        })
    };

    try {
      const handled = await handler(ctx, req);

      if (!handled) {
        return {
          ok: false,
          error: {
            code: 'NotSupported',
            message: `Unsupported engine request: ${req.engine}.${req.operation}`,
            retryable: false
          }
        };
      }

      return (
        responsePayload ?? {
          ok: false,
          error: {
            code: 'InvalidMessage',
            message: `Engine handler ${req.engine}.${req.operation} did not emit a response.`,
            retryable: false
          }
        }
      );
    } catch (err) {
      return {
        ok: false,
        error: {
          code: 'EngineError',
          message: err instanceof Error ? err.message : String(err),
          retryable: false
        }
      };
    }
  }
}
