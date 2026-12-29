import { DirectoryEngine } from '../engine/directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../engine/directory/DirectoryAuthenticationEngine';
import { SecretVault } from '../storage/SecretVault';
import {
  createRuntimeEnvelope,
  RuntimeEnvelopeSchema,
  RuntimeHelloSchema,
  RuntimeInitPayloadSchema,
  RuntimeInspectionSnapshotSchema,
  RuntimeLifecycleEventSchema,
  RuntimeMachineFactsSchema,
  RuntimeProviderSnapshotSchema,
  RuntimeEngineRequestSchema,
  type RuntimeInspectionSnapshot,
  type RuntimeLifecycleEvent,
  type RuntimeProviderSnapshot,
  type RuntimeInitPayload
} from './protocol';
import type { LabRepository } from '../storage/LabRepository';
import type { MachineRecord } from '../types';
import { NetworkEngine } from '../engine/network/NetworkEngine';
import { ProtocolServiceEngine } from '../engine/protocol/ProtocolServiceEngine';
import { DcLocatorEngine } from '../engine/protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../engine/protocol/CldapEngine';
import { DomainJoinEngine } from '../engine/directory/DomainJoinEngine';
import { MachineTrustVault } from '../storage/MachineTrustVault';
import { RpcEndpointRegistry, RpcEngine } from '../engine/protocol/RpcEngine';
import { registerDirectoryNetlogonEndpoint } from '../engine/protocol/NetlogonRpcEngine';
import { createDrsuapiEndpoint, DRSUAPI_RPC_PORT } from '../engine/protocol/DrsuapiEngine';
import { DRSUAPI_DS_BIND_GUID_W2K3 } from '../engine/protocol/DrsuapiWire';
import { DrsuapiClientService } from '../engine/protocol/DrsuapiClientService';
import { LdapServiceEngine, type LdapBoundConnection } from '../engine/protocol/LdapServiceEngine';
import { KerberosKdcEngine } from '../engine/protocol/KerberosKdcEngine';
import { KerberosApEngine } from '../engine/protocol/KerberosApEngine';
import { HttpServiceEngine } from '../engine/protocol/HttpServiceEngine';
import { SmbServiceEngine } from '../engine/protocol/SmbServiceEngine';
import { KerberosKeyVault, type KerberosKeyScope } from '../storage/KerberosKeyVault';
import { KerberosTicketCacheService } from '../engine/protocol/KerberosTicketCacheService';
import { KerberosAsExchangeRequestSchema } from '../engine/protocol/schemas';
import { LsassSessionEngine, type LsassAuthPackage, type LsassLogonType } from '../engine/security/LsassSessionEngine';

const NETLOGON_RPC_PORT = 49160;

export type RuntimeAdapterStatus =
  | 'unmounted'
  | 'mounting'
  | 'awaiting-init'
  | 'ready'
  | 'dirty'
  | 'flushing'
  | 'failed';

export interface RuntimeMountInput {
  labId: string;
  machine: MachineRecord;
  startupMode: 'first-boot' | 'locked' | 'powered-off';
  providerSnapshot?: RuntimeProviderSnapshot | null;
  provisionSteps?: Array<Record<string, unknown>>;
  labCapabilities?: string[];
}

export interface RuntimeAdapterCallbacks {
  onStatus?: (status: RuntimeAdapterStatus) => void;
  onLifecycle?: (event: RuntimeLifecycleEvent) => void;
  onSnapshot?: (snapshot: RuntimeProviderSnapshot) => void;
  onError?: (error: Error) => void;
}

interface RuntimeIdentity {
  labId: string;
  machineId: string;
  runtimeId: string;
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: number;
}

const PROTOCOL_VERSION = 1;
const REQUEST_TIMEOUT_MS = 15000;
const HANDSHAKE_TIMEOUT_MS = 20000;

function parseUnsigned64(value: unknown): bigint {
  if (value === undefined || value === null) return 0n;
  if (typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn) return value;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= 0xffffffffffffffffn) return parsed;
  }
  throw new Error('A DRSUAPI USN or hyper value must be an unsigned 64-bit integer.');
}

function stripHostOnlyDirectoryFields(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stripHostOnlyDirectoryFields);
  if (!value || typeof value !== 'object') return value;
  const output: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (key === 'credentialRef' || key === 'dsrmSecretRef' || key === 'machineTrustRef') continue;
    output[key] = stripHostOnlyDirectoryFields(child);
  }
  return output;
}

export class WinLabRuntimeAdapter {
  private readonly directoryEngine: DirectoryEngine;
  private readonly secretVault: SecretVault;
  private readonly authenticationEngine: DirectoryAuthenticationEngine;
  private readonly kerberosKeyVault: KerberosKeyVault;
  private readonly kerberosKdcEngine: KerberosKdcEngine;
  private readonly kerberosApEngine: KerberosApEngine;
  private readonly httpServiceEngine: HttpServiceEngine;
  private readonly smbServiceEngine: SmbServiceEngine;
  private readonly kerberosTicketCacheService: KerberosTicketCacheService;
  private readonly drsuapiClientService: DrsuapiClientService;
  private readonly ldapServiceEngine: LdapServiceEngine;
  private authSessionId: string | null = null;
  private ldapConnection: LdapBoundConnection | null = null;
  private iframe: HTMLIFrameElement | null = null;
  private port: MessagePort | null = null;
  private identity: RuntimeIdentity | null = null;
  private runtimeOrigin = '';
  private hostSequence = 0;
  private runtimeSequence = 0;
  private status: RuntimeAdapterStatus = 'unmounted';
  private handshakeTimer: number | null = null;
  private mountResolve: (() => void) | null = null;
  private mountReject: ((error: Error) => void) | null = null;
  private pendingInitPayload: RuntimeInitPayload | null = null;
  private runtimeInitialized = false;
  private pending = new Map<string, PendingRequest>();
  private disposed = false;
  private readonly networkEngine: NetworkEngine;
  private readonly protocolServiceEngine: ProtocolServiceEngine;
  private readonly dcLocatorEngine: DcLocatorEngine;
  private readonly cldapLocator: CldapDcLocator;
  private readonly domainJoinEngine: DomainJoinEngine;
  private readonly machineTrustVault: MachineTrustVault;
  private readonly rpcEndpointRegistry: RpcEndpointRegistry;
  private readonly rpcEngine: RpcEngine;
  private readonly lsassSessionEngine: LsassSessionEngine;
  private mountedMachineDisplayName = '';
  private netlogonEndpointKey: string | null = null;
  private netlogonEndpointUnregister: Array<() => void> = [];
  private drsuapiEndpointKey: string | null = null;
  private drsuapiEndpointUnregister: Array<() => void> = [];

  constructor(
    private readonly runtimeUrl: string,
    private readonly repository: LabRepository,
    private readonly callbacks: RuntimeAdapterCallbacks = {},
    lsassSessionEngine?: LsassSessionEngine
  ) {
    this.secretVault = new SecretVault();
    this.kerberosKeyVault = new KerberosKeyVault();
    this.lsassSessionEngine = lsassSessionEngine || new LsassSessionEngine();
    this.networkEngine = new NetworkEngine(repository);
    this.directoryEngine = new DirectoryEngine(this.repository, this.secretVault);
    this.authenticationEngine = new DirectoryAuthenticationEngine(
      this.repository, this.secretVault, undefined, undefined, this.kerberosKeyVault
    );
    this.machineTrustVault = new MachineTrustVault();
    this.kerberosKdcEngine = new KerberosKdcEngine(
      repository, this.networkEngine, this.kerberosKeyVault, undefined, undefined, this.machineTrustVault
    );
    this.kerberosApEngine = new KerberosApEngine(repository, this.kerberosKeyVault);
    this.protocolServiceEngine = new ProtocolServiceEngine(repository, this.networkEngine);
    this.ldapServiceEngine = new LdapServiceEngine(repository, this.networkEngine, this.directoryEngine, this.authenticationEngine);
    this.dcLocatorEngine = new DcLocatorEngine(this.protocolServiceEngine);
    this.cldapLocator = new CldapDcLocator(this.dcLocatorEngine, new CldapEngine(repository, this.networkEngine));
    this.rpcEndpointRegistry = new RpcEndpointRegistry();
    this.rpcEngine = new RpcEngine(this.networkEngine, this.rpcEndpointRegistry);
    this.domainJoinEngine = new DomainJoinEngine(repository, this.cldapLocator, this.authenticationEngine, this.machineTrustVault);
    this.kerberosTicketCacheService = new KerberosTicketCacheService(repository, this.cldapLocator, this.kerberosKdcEngine);
    this.drsuapiClientService = new DrsuapiClientService(this.rpcEngine, this.kerberosTicketCacheService);
    this.httpServiceEngine = new HttpServiceEngine(
      repository, this.networkEngine, this.kerberosApEngine, this.kerberosTicketCacheService
    );
    this.smbServiceEngine = new SmbServiceEngine(
      repository, this.networkEngine, this.kerberosApEngine, this.kerberosTicketCacheService,
      undefined, undefined, this.directoryEngine
    );
  }

  get currentStatus(): RuntimeAdapterStatus {
    return this.status;
  }

  async mount(container: HTMLElement, input: RuntimeMountInput): Promise<void> {
    if (this.iframe) throw new Error('A WinLab Runtime is already mounted.');
    if (input.machine.ownershipMode !== 'legacy-isolated') {
      throw new Error('The current WinLab Runtime only supports legacy-isolated Machine state.');
    }

    const url = new URL(this.runtimeUrl);
    const localHttp = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname);
    if (url.origin === window.location.origin) {
      throw new Error('WinLab Runtime must be hosted on a different Origin from the AD Lab Host.');
    }
    if (url.protocol !== 'https:' && !localHttp) {
      throw new Error('WinLab Runtime must use HTTPS, except for localhost development.');
    }
    if (window.location.protocol === 'https:' && url.protocol !== 'https:') {
      throw new Error('An HTTPS Host cannot embed an insecure HTTP Runtime.');
    }

    this.identity = {
      labId: input.labId,
      machineId: input.machine.id,
      runtimeId: crypto.randomUUID()
    };
    this.mountedMachineDisplayName = input.machine.displayName || input.machine.id;
    this.lsassSessionEngine.ensureBootSessions(input.labId, input.machine.id, this.mountedMachineDisplayName);
    this.hostSequence = 0;
    this.runtimeSequence = 0;
    this.disposed = false;
    this.runtimeInitialized = false;
    this.setStatus('mounting');
    this.runtimeOrigin = url.origin;
    url.searchParams.set('hosted', '1');
    url.searchParams.set('labId', this.identity.labId);
    url.searchParams.set('machineId', this.identity.machineId);
    url.searchParams.set('runtimeId', this.identity.runtimeId);
    url.searchParams.set('protocolVersion', String(PROTOCOL_VERSION));

    this.pendingInitPayload = RuntimeInitPayloadSchema.parse({
      protocolVersion: PROTOCOL_VERSION,
      ...this.identity,
      osProfile: {
        profileId: input.machine.osProfileId,
        version: input.machine.osProfileVersion,
        provider: 'winlab'
      },
      // Runtime v1 can initialize only stable power states. Transitional / error states
      // are recovered as powered off and can be started from the WinLab power screen.
      machinePowerState: input.machine.powerState === 'running' ? 'running' : 'stopped',
      ownershipMode: input.machine.ownershipMode,
      startupMode: input.startupMode,
      ...(input.providerSnapshot ? { providerSnapshot: input.providerSnapshot } : {}),
      ...(input.provisionSteps?.length ? { provisionSteps: input.provisionSteps } : {}),
      ...(input.labCapabilities !== undefined ? { labCapabilities: input.labCapabilities } : {}),
      capabilities: ['provider-snapshot:v1', 'machine-state:legacy-isolated']
    });

    const iframe = document.createElement('iframe');
    iframe.className = 'runtime-frame';
    iframe.title = input.machine.displayName + ' Windows Server Runtime';
    iframe.referrerPolicy = 'no-referrer';
    iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-modals');
    this.iframe = iframe;

    const mounted = new Promise<void>((resolve, reject) => {
      this.mountResolve = resolve;
      this.mountReject = reject;
      this.handshakeTimer = window.setTimeout(() => {
        this.fail(new Error('Timed out waiting for the WinLab Runtime handshake.'));
      }, HANDSHAKE_TIMEOUT_MS);
    });

    window.addEventListener('message', this.handleWindowMessage);
    container.replaceChildren(iframe);
    iframe.src = url.toString();

    try {
      await mounted;
    } catch (error) {
      const failure = error instanceof Error ? error : new Error(String(error));
      this.fail(failure);
      await this.unmount().catch(() => {});
      throw failure;
    }
  }

  private handleWindowMessage = (event: MessageEvent): void => {
    if (!this.iframe || !this.identity || event.source !== this.iframe.contentWindow) return;
    if (event.origin !== this.runtimeOrigin) return;

    const parsed = RuntimeHelloSchema.safeParse(event.data);
    if (!parsed.success) return;
    const hello = parsed.data;
    if (hello.labId !== this.identity.labId
      || hello.machineId !== this.identity.machineId
      || hello.runtimeId !== this.identity.runtimeId) return;

    window.removeEventListener('message', this.handleWindowMessage);
    const channel = new MessageChannel();
    this.port = channel.port1;
    this.port.onmessage = eventMessage => {
      void this.handleRuntimeMessage(eventMessage.data).catch(error => {
        this.callbacks.onError?.(error instanceof Error ? error : new Error(String(error)));
      });
    };
    this.port.onmessageerror = () => this.fail(new Error('WinLab Runtime sent an unreadable MessagePort payload.'));
    this.port.start();
    this.setStatus('awaiting-init');

    this.iframe.contentWindow?.postMessage({
      type: 'runtime.connect',
      protocolVersion: PROTOCOL_VERSION,
      ...this.identity,
      requestId: crypto.randomUUID()
    }, this.runtimeOrigin, [channel.port2]);
  };

  private async handleRuntimeMessage(data: unknown): Promise<void> {
    const parsed = RuntimeEnvelopeSchema.safeParse(data);
    if (!parsed.success || !this.identity) {
      this.fail(new Error('WinLab Runtime message failed protocol validation.'));
      return;
    }

    const message = parsed.data;
    if (message.labId !== this.identity.labId
      || message.machineId !== this.identity.machineId
      || message.runtimeId !== this.identity.runtimeId
      || message.sequence <= this.runtimeSequence) {
      this.fail(new Error('WinLab Runtime message has an invalid identity or sequence.'));
      return;
    }
    this.runtimeSequence = message.sequence;

    switch (message.type) {
      case 'runtime.ack': {
        const payload = message.payload as { phase?: string; ok?: boolean };
        if (payload?.phase === 'connected') {
          if (!this.pendingInitPayload) {
            this.fail(new Error('Host received a Runtime connect acknowledgement without an init payload.'));
            return;
          }
          const initPayload = this.pendingInitPayload;
          this.pendingInitPayload = null;
          this.send('runtime.init', initPayload);
          return;
        }
        this.resolvePending(message.requestId, payload);
        return;
      }
      case 'runtime.initialized':
        if (this.handshakeTimer != null) {
          window.clearTimeout(this.handshakeTimer);
          this.handshakeTimer = null;
        }
        this.runtimeInitialized = true;
        this.setStatus('ready');
        this.mountResolve?.();
        this.mountResolve = null;
        this.mountReject = null;
        return;
      case 'runtime.state.snapshot':
        await this.persistRuntimeSnapshot(message.payload);
        return;
      case 'runtime.machine-facts':
        await this.persistMachineFacts(message.payload, message.requestId);
        return;
      case 'runtime.state.dirty':
        this.setStatus('dirty');
        return;
      case 'runtime.lifecycle': {
        const lifecycle = RuntimeLifecycleEventSchema.parse(message.payload);
        this.callbacks.onLifecycle?.(lifecycle);
        this.setStatus('ready');
        return;
      }
      case 'runtime.engine.request':
        await this.handleEngineRequest(message.payload, message.requestId, message.correlationId);
        return;
      case 'runtime.inspect.result': {
        const snapshot = RuntimeInspectionSnapshotSchema.parse(message.payload);
        this.resolvePending(message.requestId, snapshot);
        return;
      }
      case 'runtime.error': {
        const payload = message.payload as { code?: string; message?: string };
        const error = new Error(payload?.message || 'WinLab Runtime reported an error.');
        if (message.requestId) this.rejectPending(message.requestId, error);
        if (this.status !== 'ready' && this.status !== 'dirty' && this.status !== 'flushing') this.fail(error);
        else this.callbacks.onError?.(error);
        return;
      }
      default:
        return;
    }
  }

  private async clearLdapConnection(): Promise<void> {
    const connection = this.ldapConnection;
    this.ldapConnection = null;
    if (!connection || !this.identity) return;
    try {
      await this.ldapServiceEngine.unbind(
        this.identity.labId, this.identity.machineId, this.identity.runtimeId, connection
      );
    } catch {
      this.authenticationEngine.revoke(
        connection.sessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
      );
    }
  }

  private async ensureNetlogonEndpoints(): Promise<void> {
    if (!this.identity) throw new Error('A Runtime identity is required before registering Netlogon.');
    const lab = await this.repository.getLab(this.identity.labId);
    const controllers = Object.values(lab.runtimeState.domainControllers).filter(dc =>
      dc.promotionState === 'active' && dc.ntdsServiceState === 'running');
    if (controllers.length !== 1) throw new Error('Domain Join currently requires one active writable Domain Controller.');
    const dc = controllers[0];
    const runtimeId = lab.runtimeState.machineCapabilities[dc.machineId]?.runtimeId;
    if (!runtimeId) throw new Error('The Domain Controller Runtime identity is unavailable.');
    const interfaces = lab.runtimeState.machineNetworks[dc.machineId]?.interfaces || {};
    const endpoints = Object.entries(interfaces).flatMap(([interfaceId, nic]) =>
      nic.adminState === 'up' ? nic.addresses.map(address => ({ interfaceId, address: address.address })) : [])
      .filter(endpoint => !!endpoint.address)
      .sort((left, right) => (left.interfaceId + ':' + left.address).localeCompare(right.interfaceId + ':' + right.address));
    if (!endpoints.length) throw new Error('The Domain Controller has no active Netlogon network endpoint.');
    const key = JSON.stringify([dc.id, runtimeId, endpoints, NETLOGON_RPC_PORT]);
    if (key === this.netlogonEndpointKey) return;
    for (const unregister of this.netlogonEndpointUnregister) unregister();
    this.netlogonEndpointUnregister = [];
    this.netlogonEndpointKey = null;
    try {
      for (const endpoint of endpoints) {
        const unregister = await registerDirectoryNetlogonEndpoint(
          this.rpcEndpointRegistry, this.repository, this.machineTrustVault, {
            labId: this.identity.labId,
            domainControllerId: dc.id,
            machineId: dc.machineId,
            interfaceId: endpoint.interfaceId,
            address: endpoint.address,
            port: NETLOGON_RPC_PORT
          }
        );
        this.netlogonEndpointUnregister.push(unregister);
      }
      this.netlogonEndpointKey = key;
    } catch (error) {
      for (const unregister of this.netlogonEndpointUnregister) unregister();
      this.netlogonEndpointUnregister = [];
      this.netlogonEndpointKey = null;
      throw error;
    }
  }

  /**
   * Register every active writable DC's DRSUAPI endpoint in this Host-owned
   * RPC registry. The endpoint remains unavailable unless the DC, NTDS
   * service and writable Configuration replica are all ready.
   */
  private async ensureDrsuapiEndpoints(): Promise<void> {
    if (!this.identity) throw new Error('A Runtime identity is required before registering DRSUAPI.');
    const lab = await this.repository.getLab(this.identity.labId);
    const registrations: Array<{
      machineId: string;
      address: string;
      servicePrincipalName: string;
    }> = [];

    for (const dc of Object.values(lab.runtimeState.domainControllers)) {
      if (dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running') continue;
      const machine = lab.runtimeState.machines[dc.machineId];
      const domain = lab.runtimeState.domains[dc.domainId];
      if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready' || !domain) continue;
      const forest = lab.runtimeState.forests[domain.forestId];
      const configurationPartition = forest
        ? lab.runtimeState.directoryPartitions[forest.configurationPartitionId]
        : undefined;
      if (!configurationPartition) continue;
      const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
        replica.domainControllerId === dc.id
        && replica.partitionId === configurationPartition.id
        && replica.mode === 'writable');
      if (replicas.length !== 1) continue;
      const server = replicas[0].objects[dc.serverObjectId];
      if (!server || server.lifecycle !== 'live') continue;
      const hostname = machine.domainMembership?.computerName || server.rdnValue;
      if (!hostname || !domain.dnsName) continue;
      const fqdn = hostname.includes('.') ? hostname.toLowerCase()
        : (hostname + '.' + domain.dnsName).toLowerCase();
      const interfaces = lab.runtimeState.machineNetworks[dc.machineId]?.interfaces || {};
      for (const nic of Object.values(interfaces)) {
        if (nic.adminState !== 'up') continue;
        for (const address of nic.addresses) {
          if (address.address) registrations.push({
            machineId: dc.machineId,
            address: address.address,
            servicePrincipalName: 'LDAP/' + fqdn
          });
        }
      }
    }

    registrations.sort((left, right) =>
      (left.machineId + ':' + left.address + ':' + left.servicePrincipalName)
        .localeCompare(right.machineId + ':' + right.address + ':' + right.servicePrincipalName));
    if (!registrations.length) throw new Error('No active writable Domain Controller has a DRSUAPI network endpoint.');
    const key = JSON.stringify([this.identity.labId, DRSUAPI_RPC_PORT, registrations]);
    if (key === this.drsuapiEndpointKey) return;

    for (const unregister of this.drsuapiEndpointUnregister) unregister();
    this.drsuapiEndpointUnregister = [];
    this.drsuapiEndpointKey = null;
    try {
      for (const registration of registrations) {
        const unregister = this.rpcEndpointRegistry.register(createDrsuapiEndpoint({
          endpoint: {
            labId: this.identity.labId,
            machineId: registration.machineId,
            address: registration.address,
            port: DRSUAPI_RPC_PORT,
            available: () => true
          },
          repository: this.repository,
          apEngine: this.kerberosApEngine,
          servicePrincipalName: registration.servicePrincipalName
        }));
        this.drsuapiEndpointUnregister.push(unregister);
      }
      this.drsuapiEndpointKey = key;
    } catch (error) {
      for (const unregister of this.drsuapiEndpointUnregister) unregister();
      this.drsuapiEndpointUnregister = [];
      this.drsuapiEndpointKey = null;
      throw error;
    }
  }

  private async persistRuntimeSnapshot(payload: unknown): Promise<void> {
    const wrapper = payload as { providerSnapshot?: unknown } | null;
    const parsed = RuntimeProviderSnapshotSchema.safeParse(wrapper?.providerSnapshot);
    const revision = parsed.success
      ? parsed.data.revision
      : (wrapper?.providerSnapshot as { revision?: number } | undefined)?.revision;

    if (!parsed.success || !this.identity || parsed.data.machineId !== this.identity.machineId) {
      const error = new Error('WinLab Runtime Provider Snapshot failed schema or Machine identity validation.');
      if (typeof revision === 'number' && Number.isInteger(revision)) {
        this.send('runtime.state.persisted', {
          revision,
          ok: false,
          error: { message: error.message }
        });
      }
      this.callbacks.onError?.(error);
      return;
    }

    try {
      await this.repository.saveSnapshot(this.identity.labId, parsed.data);
      this.send('runtime.state.persisted', { revision: parsed.data.revision, ok: true });
      if (this.status === 'dirty') this.setStatus('ready');
      this.callbacks.onSnapshot?.(parsed.data);
    } catch (error) {
      const failure = error instanceof Error ? error : new Error(String(error));
      this.send('runtime.state.persisted', {
        revision: parsed.data.revision,
        ok: false,
        error: { message: failure.message }
      });
      this.callbacks.onError?.(failure);
    }
  }

  private async persistMachineFacts(payload: unknown, requestId?: string): Promise<void> {
    const parsed = RuntimeMachineFactsSchema.safeParse(payload);
    const identity = this.identity;
    const reject = (message: string) => {
      if (requestId) this.send('runtime.machine-facts.persisted', {
        ok: false, error: { code: 'PersistenceFailed', message, retryable: true }
      }, requestId);
      else this.callbacks.onError?.(new Error(message));
    };
    if (!parsed.success || !identity) {
      reject('WinLab Runtime Machine Capability Snapshot failed schema validation.');
      return;
    }

    try {
      const revision = await this.repository.mutateLab(identity.labId, current => {
        const previous = current.runtimeState.machineCapabilities[identity.machineId];
        if (previous?.runtimeId === identity.runtimeId && parsed.data.revision <= previous.revision) {
          return { value: previous.revision, changed: false };
        }
        current.runtimeState.machineCapabilities[identity.machineId] = {
          machineId: identity.machineId,
          runtimeId: identity.runtimeId,
          ...parsed.data
        };
        current.metadata.runtimeRevision += 1;
        return { value: parsed.data.revision, changed: true };
      });
      if (requestId) this.send('runtime.machine-facts.persisted', { ok: true, result: { revision } }, requestId);
    } catch {
      reject('The Host could not persist Machine Capability facts.');
    }
  }

  private async handleEngineRequest(payload: unknown, requestId?: string, correlationId?: string): Promise<void> {
    const parsed = RuntimeEngineRequestSchema.safeParse(payload);
    if (!parsed.success || !this.identity) {
      this.send('runtime.engine.response', {
        ok: false,
        error: { code: 'InvalidMessage', message: 'The Engine request failed protocol validation.', retryable: false }
      }, requestId);
      return;
    }

    if (parsed.data.target?.machineId && parsed.data.target.machineId !== this.identity.machineId) {
      this.send('runtime.engine.response', {
        ok: false,
        error: { code: 'InvalidReference', message: 'A Runtime cannot issue Engine requests as another Machine.', retryable: false }
      }, requestId);
      return;
    }

    const requestCorrelationId = correlationId || requestId || crypto.randomUUID();
    if (parsed.data.engine === 'auth') {
      if (parsed.data.operation === 'password.set') {
        const userObjectId = parsed.data.arguments.userObjectId;
        const password = parsed.data.arguments.password;
        const expectedRevision = parsed.data.arguments.expectedRevision;
        if ((userObjectId !== undefined && typeof userObjectId !== 'string') || typeof password !== 'string'
          || typeof expectedRevision !== 'number' || !Number.isInteger(expectedRevision)) {
          this.send('runtime.engine.response', {
            ok: false,
            error: { code: 'InvalidMessage', message: 'password and expectedRevision are required; userObjectId is optional for initial Administrator setup.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.authenticationEngine.setPassword(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId,
          typeof userObjectId === 'string' ? userObjectId : undefined, password, expectedRevision, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: { configured: true, userObjectId: result.result.userObjectId } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'password.reset' || parsed.data.operation === 'password.change') {
        const args = parsed.data.arguments;
        const reset = parsed.data.operation === 'password.reset';
        if (!this.authSessionId) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before managing credentials.', retryable: false }
          }, requestId);
          return;
        }
        if (typeof args.password !== 'string' || typeof args.expectedRevision !== 'number'
          || !Number.isInteger(args.expectedRevision) || args.expectedRevision < 0
          || (reset ? typeof args.userObjectId !== 'string' : typeof args.oldPassword !== 'string')) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'InvalidMessage', message: 'Invalid password management arguments.', retryable: false }
          }, requestId);
          return;
        }
        const sessionId = this.authSessionId;
        const result = reset
          ? await this.authenticationEngine.resetPassword(
              this.identity.labId, this.identity.machineId, this.identity.runtimeId, sessionId,
              args.userObjectId as string, args.password, args.expectedRevision, requestCorrelationId)
          : await this.authenticationEngine.changePassword(
              this.identity.labId, this.identity.machineId, this.identity.runtimeId, sessionId,
              args.oldPassword as string, args.password, args.expectedRevision, requestCorrelationId);
        const context = await this.authenticationEngine.getValidatedContext(
          sessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId);
        if (!context && this.authSessionId === sessionId) this.authSessionId = null;
        if (!context && this.ldapConnection?.sessionId === sessionId) await this.clearLdapConnection();
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: { configured: true, userObjectId: result.result.userObjectId, reauthenticationRequired: !context } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'account.unlock') {
        const args = parsed.data.arguments;
        if (!this.authSessionId) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before unlocking a Domain account.', retryable: false }
          }, requestId);
          return;
        }
        if (typeof args.userObjectId !== 'string' || typeof args.expectedRevision !== 'number'
          || !Number.isInteger(args.expectedRevision) || args.expectedRevision < 0) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'InvalidMessage', message: 'userObjectId and expectedRevision are required.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.authenticationEngine.unlockAccount(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId,
          this.authSessionId, args.userObjectId, args.expectedRevision
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: { unlocked: true, userObjectId: result.result.userObjectId } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'account.policy.get') {
        if (!this.authSessionId) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before reading Domain account policy.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.authenticationEngine.getAccountLockoutPolicy(
          this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'account.password-policy.get') {
        if (!this.authSessionId) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before reading Domain password policy.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.authenticationEngine.getDomainPasswordPolicy(
          this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'kerberos.authenticate') {
        const args = parsed.data.arguments;
        if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId
          || typeof args.username !== 'string' || typeof args.password !== 'string') {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'InvalidCredentials', message: 'Username and password are required.', retryable: false }
          }, requestId);
          return;
        }
        const identity = this.identity;
        this.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
        const ticket = await this.kerberosTicketCacheService.acquireTgt(
          identity.labId, identity.machineId, identity.runtimeId,
          { principal: args.username, password: args.password }, requestCorrelationId
        );
        if (!ticket.ok) {
          const locked = ticket.error.kerberosErrorCode === 18;
          const code = ticket.error.code === 'KRB_CACHE_PRINCIPAL_DISABLED' ? 'ACCOUNT_DISABLED'
            : locked ? 'ACCOUNT_LOCKED' : ticket.error.code;
          this.send('runtime.engine.response', {
            ok: false, error: { code, message: locked ? 'The account is locked.' : ticket.error.message, retryable: false }
          }, requestId);
          return;
        }
        const principalSid = (ticket.result as { principalSid?: string }).principalSid;
        if (!principalSid) {
          this.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'KRB_CACHE_INVALID_RESULT', message: 'The KDC did not return a verified principal identity.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.authenticationEngine.authenticateKerberos(
          identity.labId, identity.machineId, identity.runtimeId, principalSid
        );
        if (!result.ok) {
          this.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
          this.send('runtime.engine.response', {
            ok: false, error: { code: result.code, message: result.message, retryable: false }
          }, requestId);
          return;
        }
        await this.clearLdapConnection();
        if (this.authSessionId) this.authenticationEngine.revoke(
          this.authSessionId, identity.labId, identity.machineId, identity.runtimeId);
        this.authSessionId = result.session.sessionId;
        const lsassSession = await this.registerDomainLsassSession(
          identity.labId,
          identity.machineId,
          result.session.principalSid,
          result.session.principalName,
          result.session.domainDnsName,
          result.session.domainNetbiosName,
          result.session.tokenSids,
          'Kerberos'
        );
        this.send('runtime.engine.response', {
          ok: true,
          result: {
            authenticated: true,
            principalSid: result.session.principalSid,
            principalName: result.session.principalName,
            domainDnsName: result.session.domainDnsName,
            domainNetbiosName: result.session.domainNetbiosName,
            tokenSids: [...result.session.tokenSids],
            expiresAt: result.session.expiresAt,
            authenticationType: 'kerberos',
            logonId: lsassSession.logonId
          }
        }, requestId);
        return;
      }
      if (parsed.data.operation === 'authenticate') {
        const username = parsed.data.arguments.username;
        const password = parsed.data.arguments.password;
        if (typeof username !== 'string' || typeof password !== 'string') {
          this.send('runtime.engine.response', {
            ok: false,
            error: { code: 'InvalidCredentials', message: 'Username and password are required.', retryable: false }
          }, requestId);
          return;
        }
        await this.clearLdapConnection();
        const result = await this.authenticationEngine.authenticate(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId, username, password
        );
        if (!result.ok) {
          this.send('runtime.engine.response', {
            ok: false,
            error: { code: result.code, message: result.message, retryable: false }
          }, requestId);
          return;
        }
        if (this.authSessionId) this.authenticationEngine.revoke(
          this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId);
        this.authSessionId = result.session.sessionId;
        const lsassSession = await this.registerDomainLsassSession(
          this.identity.labId,
          this.identity.machineId,
          result.session.principalSid,
          result.session.principalName,
          result.session.domainDnsName,
          result.session.domainNetbiosName,
          result.session.tokenSids,
          'Negotiate'
        );
        this.send('runtime.engine.response', {
          ok: true,
          result: {
            authenticated: true,
            principalSid: result.session.principalSid,
            principalName: result.session.principalName,
            domainDnsName: result.session.domainDnsName,
            tokenSids: [...result.session.tokenSids],
            expiresAt: result.session.expiresAt,
            logonId: lsassSession.logonId
          }
        }, requestId);
        return;
      }
      if (parsed.data.operation === 'logout') {
        await this.clearLdapConnection();
        if (this.authSessionId) {
          this.authenticationEngine.revoke(
            this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
          );
          this.authSessionId = null;
        }
        const activeInteractive = this.lsassSessionEngine.getCurrentInteractiveSession(
          this.identity.labId, this.identity.machineId
        );
        if (activeInteractive) {
          this.lsassSessionEngine.logoffSession(this.identity.labId, this.identity.machineId, activeInteractive.logonId);
        }
        this.kerberosTicketCacheService.purge(this.identity.labId, this.identity.machineId, this.identity.runtimeId, {});
        this.send('runtime.engine.response', { ok: true, result: { authenticated: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'session.get') {
        const sessionId = this.authSessionId || this.ldapConnection?.sessionId || null;
        const validated = sessionId
          ? await this.authenticationEngine.getValidatedContext(
              sessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId)
          : null;
        const isCurrent = !!sessionId && (this.authSessionId === sessionId || this.ldapConnection?.sessionId === sessionId);
        const context = isCurrent ? validated : null;
        if (!context && this.authSessionId === sessionId) this.authSessionId = null;
        if (!context && this.ldapConnection?.sessionId === sessionId) await this.clearLdapConnection();
        const activeInteractive = this.lsassSessionEngine.getCurrentInteractiveSession(
          this.identity.labId, this.identity.machineId
        );
        this.send('runtime.engine.response', {
          ok: true,
          result: context ? {
            authenticated: true,
            principalSid: context.principalSid,
            tokenSids: [...context.tokenSids],
            expiresAt: context.expiresAt,
            authenticationType: context.authenticationType,
            ...(activeInteractive ? { logonId: activeInteractive.logonId } : {})
          } : { authenticated: false }
        }, requestId);
        return;
      }
      this.send('runtime.engine.response', {
        ok: false,
        error: { code: 'NotSupported', message: 'The requested Authentication Engine operation is not supported.', retryable: false }
      }, requestId);
      return;
    }
    if (parsed.data.engine === 'security') {
      const identity = this.identity;
      const args = parsed.data.arguments;
      if (parsed.data.operation === 'lsass.sessions.list') {
        this.lsassSessionEngine.ensureBootSessions(identity.labId, identity.machineId, this.mountedMachineDisplayName || identity.machineId);
        const sessions = this.lsassSessionEngine.listSessions(identity.labId, identity.machineId);
        const protection = this.lsassSessionEngine.getMachineProtection(identity.labId, identity.machineId);
        this.send('runtime.engine.response', { ok: true, result: { sessions, protection } }, requestId);
        return;
      }
      if (parsed.data.operation === 'lsass.session.current') {
        this.lsassSessionEngine.ensureBootSessions(identity.labId, identity.machineId, this.mountedMachineDisplayName || identity.machineId);
        const session = this.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        this.send('runtime.engine.response', { ok: true, result: { session } }, requestId);
        return;
      }
      if (parsed.data.operation === 'lsass.session.register') {
        const username = typeof args.username === 'string' && args.username.trim() ? args.username.trim() : '';
        const domain = typeof args.domain === 'string' && args.domain.trim() ? args.domain.trim() : (this.mountedMachineDisplayName || identity.machineId);
        const principalSid = typeof args.principalSid === 'string' && args.principalSid.trim() ? args.principalSid.trim() : '';
        if (!username || !principalSid) {
          this.send('runtime.engine.response', {
            ok: false,
            error: { code: 'InvalidArguments', message: 'username and principalSid are required.', retryable: false }
          }, requestId);
          return;
        }
        const logonType = (typeof args.logonType === 'string' ? args.logonType : 'Interactive') as LsassLogonType;
        const authPackage = (typeof args.authPackage === 'string' ? args.authPackage : 'NTLM') as LsassAuthPackage;
        const logonServer = typeof args.logonServer === 'string' && args.logonServer.trim()
          ? args.logonServer.trim()
          : (this.mountedMachineDisplayName || identity.machineId);
        const keyVaultScope = await this.resolveDomainKeyVaultScope(identity.labId, domain, principalSid, username);
        const session = this.lsassSessionEngine.registerLogonSession({
          labId: identity.labId,
          machineId: identity.machineId,
          machineName: this.mountedMachineDisplayName || identity.machineId,
          username,
          domain,
          principalSid,
          logonType,
          authPackage,
          logonServer,
          isAdmin: args.isAdmin === true,
          ...(keyVaultScope ? { keyVaultScope } : {}),
          ...(typeof args.localPassword === 'string' && args.localPassword.length > 0 ? { localPassword: args.localPassword } : {})
        });
        this.send('runtime.engine.response', { ok: true, result: { session } }, requestId);
        return;
      }
      if (parsed.data.operation === 'lsass.privilege.enable') {
        const privilegeName = typeof args.privilege === 'string' ? args.privilege : '';
        const current = this.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        const logonId = typeof args.logonId === 'string' && args.logonId ? args.logonId : (current?.logonId || '');
        const outcome = this.lsassSessionEngine.enablePrivilege(identity.labId, identity.machineId, logonId, privilegeName);
        this.send('runtime.engine.response', outcome.ok
          ? { ok: true, result: { logonId, privilege: privilegeName, enabled: true } }
          : { ok: false, error: { code: outcome.errorCode || 'PRIVILEGE_ERROR', message: outcome.message || 'Privilege enable failed.', retryable: false } }, requestId);
        return;
      }
      if (parsed.data.operation === 'lsass.credentials.read') {
        const current = this.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        const logonId = typeof args.logonId === 'string' && args.logonId ? args.logonId : (current?.logonId || '');
        const outcome = await this.lsassSessionEngine.readSessionCredentials(
          identity.labId, identity.machineId, logonId, this.kerberosKeyVault
        );
        this.send('runtime.engine.response', outcome.ok
          ? { ok: true, result: { entries: outcome.entries || [] } }
          : { ok: false, error: { code: outcome.errorCode || 'ACCESS_DENIED', message: outcome.message || 'LSASS access denied.', retryable: false } }, requestId);
        return;
      }
      this.send('runtime.engine.response', {
        ok: false,
        error: { code: 'NotSupported', message: 'The requested Security Engine operation is not supported.', retryable: false }
      }, requestId);
      return;
    }
    if (parsed.data.engine === 'network') {
      const result = await this.networkEngine.execute(
        this.identity.labId,
        this.identity.machineId,
        {
          ...parsed.data,
          target: { machineId: this.identity.machineId }
        },
        requestCorrelationId
      );
      this.send('runtime.engine.response', result.ok
        ? { ok: true, result: result.result, networkRevision: result.networkRevision }
        : { ok: false, error: result.error, networkRevision: result.networkRevision }, requestId);
      return;
    }

    if (parsed.data.engine === 'protocol' && ['domain.join.preflight', 'domain.join.prepare', 'domain.join.enable', 'domain.join.status', 'domain.join', 'domain.leave'].includes(parsed.data.operation)) {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', { ok: false, error: { code: 'InvalidReference', message: 'Join preparation uses the calling Machine and selected network DC.', retryable: false } }, requestId);
        return;
      }
      try {
        const args = [this.identity.labId, this.identity.machineId, this.identity.runtimeId, parsed.data.arguments] as const;
        let result;
        if (parsed.data.operation === 'domain.join.preflight') {
          result = await this.domainJoinEngine.preflight(...args, requestCorrelationId);
        } else if (parsed.data.operation === 'domain.join.prepare') {
          result = await this.domainJoinEngine.prepare(...args, requestCorrelationId);
        } else if (parsed.data.operation === 'domain.join.enable') {
          result = await this.domainJoinEngine.enableAccount(...args, requestCorrelationId);
        } else if (parsed.data.operation === 'domain.join') {
          await this.ensureNetlogonEndpoints();
          result = await this.domainJoinEngine.join(this.rpcEngine, NETLOGON_RPC_PORT, ...args, requestCorrelationId);
        } else if (parsed.data.operation === 'domain.leave') {
          result = await this.domainJoinEngine.leave(...args, requestCorrelationId);
        } else {
          result = await this.domainJoinEngine.status(...args);
        }
        this.send('runtime.engine.response', result.ok ? { ok: true, result: result.result } : { ok: false, error: result.error }, requestId);
      } catch {
        this.send('runtime.engine.response', { ok: false, error: { code: 'DOMAIN_JOIN_FAILED', message: 'The Host could not complete Domain Join.', retryable: true } }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'dc.validate') {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', { ok: false, error: { code: 'InvalidReference', message: 'DC validation uses the calling Machine and network, not a selected Domain or Service Instance.', retryable: false } }, requestId);
        return;
      }
      try {
        const result = await this.cldapLocator.locate(this.identity.labId, this.identity.machineId, parsed.data.arguments, requestCorrelationId);
        this.send('runtime.engine.response', result.ok ? { ok: true, result: result.result } : { ok: false, error: result.error }, requestId);
      } catch {
        this.send('runtime.engine.response', { ok: false, error: { code: 'DC_LOCATOR_VALIDATION_FAILURE', message: 'The Host could not complete LDAP Ping validation.', retryable: true } }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol'
      && ['kerberos.cache.kinit', 'kerberos.cache.list', 'kerberos.cache.get', 'kerberos.cache.purge'].includes(parsed.data.operation)) {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'InvalidReference', message: 'Kerberos ticket caches are scoped to the calling Machine Runtime.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const identity = this.identity;
        const result = parsed.data.operation === 'kerberos.cache.kinit'
          ? await this.kerberosTicketCacheService.acquireTgt(
              identity.labId, identity.machineId, identity.runtimeId, parsed.data.arguments, requestCorrelationId
            )
          : parsed.data.operation === 'kerberos.cache.get'
            ? await this.kerberosTicketCacheService.getServiceTicket(
                identity.labId, identity.machineId, identity.runtimeId, parsed.data.arguments
              )
            : parsed.data.operation === 'kerberos.cache.list'
              ? this.kerberosTicketCacheService.list(
                  identity.labId, identity.machineId, identity.runtimeId, parsed.data.arguments
                )
              : this.kerberosTicketCacheService.purge(
                  identity.labId, identity.machineId, identity.runtimeId, parsed.data.arguments
                );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } }, requestId);
      } catch {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'KRB_CACHE_OPERATION_FAILED', message: 'The Host Kerberos ticket-cache operation failed.', retryable: true }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol'
      && ['drsuapi.bind', 'drsuapi.unbind', 'drsuapi.getncchanges'].includes(parsed.data.operation)) {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'DRSUAPI uses a selected network DC address and LDAP SPN, not a Service Instance or Domain ID.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const identity = this.identity;
        let result;
        if (parsed.data.operation === 'drsuapi.bind') {
          const args = parsed.data.arguments;
          if (typeof args.serverAddress !== 'string' || typeof args.servicePrincipalName !== 'string') {
            this.send('runtime.engine.response', {
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'serverAddress and servicePrincipalName are required.', retryable: false }
            }, requestId);
            return;
          }
          await this.ensureDrsuapiEndpoints();
          result = await this.drsuapiClientService.bind(
            identity.labId, identity.machineId, identity.runtimeId,
            { serverAddress: args.serverAddress, servicePrincipalName: args.servicePrincipalName },
            requestCorrelationId
          );
        } else if (parsed.data.operation === 'drsuapi.unbind') {
          const connectionId = parsed.data.arguments.connectionId;
          if (typeof connectionId !== 'string' || !connectionId) {
            this.send('runtime.engine.response', {
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'connectionId is required.', retryable: false }
            }, requestId);
            return;
          }
          result = await this.drsuapiClientService.unbind(
            identity.labId, identity.machineId, identity.runtimeId, connectionId, requestCorrelationId
          );
        } else {
          const args = parsed.data.arguments;
          const connectionId = args.connectionId;
          const namingContext = args.namingContext;
          if (typeof connectionId !== 'string' || !connectionId || !namingContext || typeof namingContext !== 'object'
            || typeof (namingContext as Record<string, unknown>).guid !== 'string'
            || typeof (namingContext as Record<string, unknown>).sid !== 'string'
            || typeof (namingContext as Record<string, unknown>).dn !== 'string') {
            this.send('runtime.engine.response', {
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'connectionId and namingContext {guid, sid, dn} are required.', retryable: false }
            }, requestId);
            return;
          }
          const nc = namingContext as { guid: string; sid: string; dn: string };
          const high = args.highWatermark && typeof args.highWatermark === 'object'
            ? args.highWatermark as Record<string, unknown> : {};
          const getChanges = await this.drsuapiClientService.getNCChanges(
            identity.labId, identity.machineId, identity.runtimeId, connectionId,
            {
              destinationDsaGuid: typeof args.destinationDsaGuid === 'string' ? args.destinationDsaGuid : DRSUAPI_DS_BIND_GUID_W2K3,
              sourceDsaInvocationId: typeof args.sourceDsaInvocationId === 'string'
                ? args.sourceDsaInvocationId : '00000000-0000-0000-0000-000000000000',
              namingContext: nc,
              highWatermark: {
                usnHighObjUpdate: parseUnsigned64(high.tmpHighestUsn),
                usnReserved: parseUnsigned64(high.reservedUsn),
                usnHighPropUpdate: parseUnsigned64(high.highestUsn)
              },
              replicaFlags: typeof args.replicaFlags === 'number' ? args.replicaFlags : 0,
              maxObjectCount: typeof args.maxObjectCount === 'number' ? args.maxObjectCount : 100,
              maxNdrSize: typeof args.maxNdrSize === 'number' ? args.maxNdrSize : 1024 * 1024,
              extendedOp: typeof args.extendedOp === 'number' ? args.extendedOp : 0,
              fsmoInfo: parseUnsigned64(args.fsmoInfo),
              moreFlags: typeof args.moreFlags === 'number' ? args.moreFlags : 0
            },
            requestCorrelationId
          );
          result = getChanges.ok ? {
            ok: true as const,
            result: {
              ...getChanges.result,
              oldHighWatermark: {
                tmpHighestUsn: getChanges.result.usnvecFrom.usnHighObjUpdate.toString(),
                reservedUsn: getChanges.result.usnvecFrom.usnReserved.toString(),
                highestUsn: getChanges.result.usnvecFrom.usnHighPropUpdate.toString()
              },
              newHighWatermark: {
                tmpHighestUsn: getChanges.result.usnvecTo.usnHighObjUpdate.toString(),
                reservedUsn: getChanges.result.usnvecTo.usnReserved.toString(),
                highestUsn: getChanges.result.usnvecTo.usnHighPropUpdate.toString()
              }
            }
          } : getChanges;
        }
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'DRSUAPI_OPERATION_FAILED',
            message: cause instanceof Error ? cause.message : 'The Host could not complete the DRSUAPI operation.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol'
      && ['kerberos.as', 'kerberos.tgs'].includes(parsed.data.operation)) {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'InvalidReference', message: 'Kerberos selects its KDC through the delivered network endpoint, not a Service Instance or Domain ID.', retryable: false }
        }, requestId);
        return;
      }
      const args = KerberosAsExchangeRequestSchema.safeParse(parsed.data.arguments);
      if (!args.success) {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'KDC_INVALID_REQUEST', message: 'Kerberos AS exchange arguments failed validation.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = parsed.data.operation === 'kerberos.tgs'
          ? await this.kerberosKdcEngine.exchangeTgs(
              this.identity.labId, this.identity.machineId, this.identity.runtimeId,
              args.data.serverAddress, args.data.transport, args.data.requestPayload, requestCorrelationId
            )
          : await this.kerberosKdcEngine.exchangeAs(
              this.identity.labId, this.identity.machineId, this.identity.runtimeId,
              args.data.serverAddress, args.data.transport, args.data.requestPayload, requestCorrelationId
            );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } }, requestId);
      } catch {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'KDC_SERVER_UNAVAILABLE', message: 'The Host Kerberos KDC could not complete the Kerberos exchange.', retryable: true }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'dc.locate') {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'InvalidReference', message: 'DC discovery uses the calling Machine DNS configuration, not a selected Domain or Service Instance.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.dcLocatorEngine.discover(this.identity.labId, this.identity.machineId,
          parsed.data.arguments, requestCorrelationId);
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result } : { ok: false, error: result.error }, requestId);
      } catch {
        this.send('runtime.engine.response', {
          ok: false, error: { code: 'DC_LOCATOR_DNS_FAILURE', message: 'The Host could not complete DC discovery.', retryable: true }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'smb.service.sync') {
      if ((parsed.data.target?.machineId && parsed.data.target.machineId !== this.identity.machineId)
        || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB service synchronization can only configure the calling Machine.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.smbServiceEngine.syncService(
          this.identity.labId, this.identity.machineId, parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The SMB service configuration failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'smb.exchange') {
      if ((parsed.data.target?.machineId && parsed.data.target.machineId !== this.identity.machineId)
        || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB selects the server through the delivered network endpoint; only the calling Machine may appear as a request context.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.smbServiceEngine.request(
          this.identity.labId, this.identity.machineId, parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host SMB exchange failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'smb.session.setup') {
      if ((parsed.data.target?.machineId && parsed.data.target.machineId !== this.identity.machineId)
        || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB Session Setup selects the server through the network endpoint; only the calling Machine may appear as a request context.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.smbServiceEngine.sessionSetupWithCachedTicket(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId,
          parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The SMB Kerberos Session Setup failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'http.service.sync') {
      if ((parsed.data.target?.machineId && parsed.data.target.machineId !== this.identity.machineId)
        || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP service synchronization can only configure the calling Machine.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.httpServiceEngine.syncService(
          this.identity.labId, this.identity.machineId, parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The HTTP service configuration failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'http.whoami') {
      if (parsed.data.target?.machineId || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP whoami selects the server through the network endpoint and the client ticket cache, not a target Machine or Service Instance.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.httpServiceEngine.requestWithCachedTicket(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId,
          parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host HTTP whoami request failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'http.request') {
      if (parsed.data.target?.machineId || parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP selects the server through the delivered network endpoint, not a target Machine or Service Instance.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.httpServiceEngine.request(
          this.identity.labId, this.identity.machineId, parsed.data.arguments, requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host HTTP request failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && parsed.data.operation === 'dns.resolve') {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'DNS client queries cannot select a Service Instance or Domain identity.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.protocolServiceEngine.resolveDns(
          this.identity.labId,
          this.identity.machineId,
          parsed.data.arguments,
          requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'DNS_SERVER_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Protocol Service Engine failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && (
      parsed.data.operation === 'service.list'
      || parsed.data.operation.startsWith('dns.service.')
      || parsed.data.operation.startsWith('dns.zone.')
      || parsed.data.operation.startsWith('dns.record.')
    )) {
      if (parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'DNS administration cannot target a Directory Domain.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.protocolServiceEngine.manageDns(
          this.identity.labId,
          this.identity.machineId,
          parsed.data.operation,
          parsed.data.target?.serviceInstanceId,
          parsed.data.arguments,
          requestCorrelationId
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'DNS_SERVER_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The DNS administration request failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'protocol' && ['ldap.bind', 'ldap.search', 'ldap.unbind', 'ldap.rootdse'].includes(parsed.data.operation)) {
      if (parsed.data.target?.serviceInstanceId || parsed.data.target?.domainId) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'InvalidReference', message: 'LDAP client operations select the server through the network endpoint, not a Service Instance or Domain ID.', retryable: false }
        }, requestId);
        return;
      }
      try {
        if (parsed.data.operation === 'ldap.rootdse') {
          const result = await this.ldapServiceEngine.searchRootDse(
            this.identity.labId, this.identity.machineId, this.identity.runtimeId,
            parsed.data.arguments, requestCorrelationId
          );
          this.send('runtime.engine.response', result.ok
            ? { ok: true, result: result.result }
            : { ok: false, error: result.error }, requestId);
          return;
        }
        if (parsed.data.operation === 'ldap.bind') {
          await this.clearLdapConnection();
          const result = await this.ldapServiceEngine.bind(
            this.identity.labId, this.identity.machineId, this.identity.runtimeId,
            parsed.data.arguments, requestCorrelationId
          );
          if (!result.ok) {
            this.send('runtime.engine.response', { ok: false, error: result.error }, requestId);
            return;
          }
          if (result.result.connection && this.authSessionId) {
            this.authenticationEngine.revoke(
              this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
            );
            this.authSessionId = null;
          }
          this.ldapConnection = result.result.connection || null;
          this.send('runtime.engine.response', { ok: true, result: result.result.response }, requestId);
          return;
        }
        if (parsed.data.operation === 'ldap.unbind') {
          const connection = this.ldapConnection;
          await this.clearLdapConnection();
          this.send('runtime.engine.response', {
            ok: true, result: { unbound: !!connection }
          }, requestId);
          return;
        }
        const connection = this.ldapConnection;
        if (!connection) {
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'Complete an LDAP Bind before issuing a Search request.', retryable: false }
          }, requestId);
          return;
        }
        const authContext = await this.authenticationEngine.getValidatedContext(
          connection.sessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
        );
        if (!authContext) {
          await this.clearLdapConnection();
          this.send('runtime.engine.response', {
            ok: false, error: { code: 'AuthenticationRequired', message: 'The LDAP Bind session has expired or its Domain Controller is unavailable.', retryable: false }
          }, requestId);
          return;
        }
        const result = await this.ldapServiceEngine.search(
          this.identity.labId, this.identity.machineId, this.identity.runtimeId,
          connection, authContext, parsed.data.arguments, requestCorrelationId
        );
        if (!result.ok && result.error.code === 'LDAP_SESSION_INVALID') await this.clearLdapConnection();
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'LDAP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The LDAP Protocol Service failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    if (parsed.data.engine === 'directory') {
      const sessionId = this.authSessionId || this.ldapConnection?.sessionId || null;
      const validated = sessionId
        ? await this.authenticationEngine.getValidatedContext(
            sessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId)
        : null;
      const isCurrent = !!sessionId && (this.authSessionId === sessionId || this.ldapConnection?.sessionId === sessionId);
      const authContext = isCurrent ? validated : null;
      if (!authContext && this.authSessionId === sessionId) this.authSessionId = null;
      if (!authContext && this.ldapConnection?.sessionId === sessionId) await this.clearLdapConnection();
      // Only the bootstrap and topology metadata operations are available
      // without a domain session. Directory records and ACLs require a token.
      const publicBootstrapOperations = new Set([
        'forest.preflight', 'forest.bootstrap', 'forest.get', 'domain.get', 'domain.list',
        'domain.child.preflight', 'partition.list', 'dc.list',
        'replica.list', 'dc.activate', 'dc.dns.register', 'schema.class.list', 'schema.class.get',
        'schema.attribute.list', 'schema.attribute.get'
      ]);
      if (!publicBootstrapOperations.has(parsed.data.operation) && !authContext) {
        this.send('runtime.engine.response', {
          ok: false,
          error: { code: 'AuthenticationRequired', message: 'Sign in with a Domain account before reading or modifying Directory objects.', retryable: false }
        }, requestId);
        return;
      }
      try {
        const result = await this.directoryEngine.execute(
          this.identity.labId,
          this.identity.machineId,
          this.identity.runtimeId,
          parsed.data.operation,
          parsed.data.arguments,
          requestCorrelationId,
          authContext || undefined
        );
        this.send('runtime.engine.response', result.ok
          ? { ok: true, result: stripHostOnlyDirectoryFields(result.result), directoryRevision: result.directoryRevision }
          : { ok: false, error: result.error }, requestId);
      } catch (cause) {
        this.send('runtime.engine.response', {
          ok: false,
          error: {
            code: 'DirectoryEngineUnavailable',
            message: cause instanceof Error ? cause.message : 'The Directory Engine failed.',
            retryable: true
          }
        }, requestId);
      }
      return;
    }

    this.send('runtime.engine.response', {
      ok: false,
      error: { code: 'NotSupported', message: 'The requested Protocol or Directory Engine operation is not implemented.', retryable: false }
    }, requestId);
  }

  private send(type: string, payload: unknown, requestId?: string): void {
    if (!this.port || !this.identity || this.disposed) throw new Error('WinLab Runtime MessagePort is unavailable.');
    this.port.postMessage(createRuntimeEnvelope(
      this.identity,
      ++this.hostSequence,
      type,
      payload,
      requestId
    ));
  }

  private requestControl(operation: 'flush' | 'lock' | 'boot' | 'shutdown' | 'restart' | 'dispose'): Promise<unknown> {
    const requestId = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error('WinLab Runtime control request timed out: ' + operation));
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(requestId, { resolve, reject, timer });
      try {
        this.send('runtime.control', { operation }, requestId);
      } catch (error) {
        window.clearTimeout(timer);
        this.pending.delete(requestId);
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  private resolvePending(requestId: string | undefined, value: unknown): void {
    if (!requestId) return;
    const pending = this.pending.get(requestId);
    if (!pending) return;
    window.clearTimeout(pending.timer);
    this.pending.delete(requestId);
    pending.resolve(value);
  }

  private rejectPending(requestId: string, error: Error): void {
    const pending = this.pending.get(requestId);
    if (!pending) return;
    window.clearTimeout(pending.timer);
    this.pending.delete(requestId);
    pending.reject(error);
  }

  private fail(error: Error): void {
    this.setStatus('failed');
    this.mountReject?.(error);
    this.mountReject = null;
    this.mountResolve = null;
    this.pendingInitPayload = null;
    for (const [requestId, pending] of this.pending) {
      window.clearTimeout(pending.timer);
      pending.reject(error);
      this.pending.delete(requestId);
    }
    this.callbacks.onError?.(error);
  }

  private setStatus(status: RuntimeAdapterStatus): void {
    this.status = status;
    this.callbacks.onStatus?.(status);
  }

  async flush(): Promise<void> {
    this.setStatus('flushing');
    try {
      await this.requestControl('flush');
      if (!this.disposed) this.setStatus('ready');
    } catch (error) {
      if (!this.disposed) this.setStatus('dirty');
      throw error;
    }
  }

  async lock(): Promise<void> {
    await this.requestControl('lock');
  }

  async restart(): Promise<void> {
    await this.requestControl('restart');
  }

  async shutdown(): Promise<void> {
    await this.requestControl('shutdown');
  }

  async boot(): Promise<void> {
    await this.requestControl('boot');
  }

  async inspect(): Promise<RuntimeInspectionSnapshot> {
    if (!this.port || !this.runtimeInitialized || this.disposed) {
      throw new Error('WinLab Runtime is not ready for inspection.');
    }
    const requestId = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error('WinLab Runtime inspection request timed out.'));
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(requestId, {
        resolve: value => resolve(value as RuntimeInspectionSnapshot),
        reject,
        timer
      });
      try {
        this.send('runtime.inspect', {}, requestId);
      } catch (error) {
        window.clearTimeout(timer);
        this.pending.delete(requestId);
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  async unmount(): Promise<void> {
    const iframe = this.iframe;
    if (!iframe) return;

    // Never remove a live Runtime if its final Host-owned snapshot was not acknowledged.
    if (this.port && this.runtimeInitialized && !this.disposed) {
      try {
        await this.requestControl('dispose');
      } catch (error) {
        this.setStatus('dirty');
        throw error;
      }
    }

    await this.clearLdapConnection();
    if (this.identity) this.drsuapiClientService.dispose(
      this.identity.labId, this.identity.machineId, this.identity.runtimeId
    );
    this.kerberosTicketCacheService.dispose();
    for (const unregister of this.drsuapiEndpointUnregister) unregister();
    this.drsuapiEndpointUnregister = [];
    this.drsuapiEndpointKey = null;
    for (const unregister of this.netlogonEndpointUnregister) unregister();
    this.netlogonEndpointUnregister = [];
    this.netlogonEndpointKey = null;
    if (this.identity) {
      if (this.authSessionId) {
        this.authenticationEngine.revoke(
          this.authSessionId, this.identity.labId, this.identity.machineId, this.identity.runtimeId
        );
        this.authSessionId = null;
      }
      this.authenticationEngine.revokeRuntime(this.identity.labId, this.identity.machineId, this.identity.runtimeId);
    }
    this.disposed = true;
    this.runtimeInitialized = false;
    if (this.handshakeTimer != null) window.clearTimeout(this.handshakeTimer);
    window.removeEventListener('message', this.handleWindowMessage);
    for (const [requestId, pending] of this.pending) {
      window.clearTimeout(pending.timer);
      pending.reject(new Error('WinLab Runtime was unmounted.'));
      this.pending.delete(requestId);
    }
    this.port?.close();
    this.port = null;
    iframe.remove();
    this.iframe = null;
    this.identity = null;
    this.setStatus('unmounted');
  }

  private async resolveDomainKeyVaultScope(
    labId: string,
    domainName: string,
    principalSid: string,
    principalName: string
  ): Promise<KerberosKeyScope | undefined> {
    const lab = await this.repository.getLab(labId);
    if (!lab) return undefined;
    const normalized = domainName.trim().toLowerCase();
    const domain = Object.values(lab.runtimeState.domains).find(item =>
      item.dnsName.toLowerCase() === normalized || item.netbiosName.toLowerCase() === normalized
    );
    if (!domain) return undefined;
    return {
      labId,
      domainId: domain.id,
      principalSid,
      principalName,
      realm: domain.dnsName,
      kind: principalName.endsWith('$') ? 'computer' : 'user'
    };
  }

  private async registerDomainLsassSession(
    labId: string,
    machineId: string,
    principalSid: string,
    principalName: string,
    domainDnsName: string,
    domainNetbiosName: string | undefined,
    tokenSids: string[],
    authPackage: LsassAuthPackage
  ) {
    const isAdmin = tokenSids.some(sid =>
      sid === 'S-1-5-32-544'
      || sid.endsWith('-500')
      || sid.endsWith('-512')
      || sid.endsWith('-519')
    );
    const keyVaultScope = await this.resolveDomainKeyVaultScope(labId, domainDnsName, principalSid, principalName);
    const domainLabel = (domainNetbiosName || domainDnsName.split('.')[0] || domainDnsName).toUpperCase();
    return this.lsassSessionEngine.registerLogonSession({
      labId,
      machineId,
      machineName: this.mountedMachineDisplayName || machineId,
      username: principalName,
      domain: domainLabel,
      principalSid,
      logonType: 'Interactive',
      authPackage,
      logonServer: domainDnsName.toUpperCase(),
      isAdmin,
      ...(keyVaultScope ? { keyVaultScope } : {})
    });
  }
}
