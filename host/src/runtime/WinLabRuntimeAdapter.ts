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
import { LsassSessionEngine, type LsassAuthPackage } from '../engine/security/LsassSessionEngine';
import type { RuntimeHandlerContext } from './handlers/RuntimeHandlerContext';
import { handleAuthEngineRequest } from './handlers/authHandler';
import { handleSecurityEngineRequest } from './handlers/securityHandler';
import { handleProtocolEngineRequest } from './handlers/protocolHandler';
import { handleDirectoryEngineRequest } from './handlers/directoryHandler';
import { handleMachineEngineRequest } from './handlers/machineHandler';
import { MachineStateEngine } from '../engine/machine/MachineStateEngine';
import { MachineSamEngine } from '../engine/machine/MachineSamEngine';
import { InteractiveLogonEngine } from '../engine/security/InteractiveLogonEngine';
import { createLabEngineBundle, type LabEngineBundle } from './LabEngineBundle';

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
  autoLogon?: { username: string; password: string };
  locale?: 'en' | 'zh';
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
  private lastPersistedRevision = 0;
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
  private readonly machineStateEngine: MachineStateEngine;
  private readonly machineSamEngine: MachineSamEngine;
  private readonly interactiveLogonEngine: InteractiveLogonEngine;
  private machineStateUnsubscribe: (() => void) | null = null;
  private mountedMachineDisplayName = '';
  private netlogonEndpointKey: string | null = null;
  private netlogonEndpointUnregister: Array<() => void> = [];
  private drsuapiEndpointKey: string | null = null;
  private drsuapiEndpointUnregister: Array<() => void> = [];

  private readonly ownsEngineBundle: boolean;

  constructor(
    private readonly runtimeUrl: string,
    private readonly repository: LabRepository,
    private readonly callbacks: RuntimeAdapterCallbacks = {},
    lsassSessionEngine?: LsassSessionEngine,
    sharedEngines?: LabEngineBundle
  ) {
    this.ownsEngineBundle = !sharedEngines;
    const bundle = sharedEngines ?? createLabEngineBundle(repository, lsassSessionEngine);
    this.secretVault = bundle.secretVault;
    this.kerberosKeyVault = bundle.kerberosKeyVault;
    this.lsassSessionEngine = bundle.lsassSessionEngine;
    this.machineStateEngine = bundle.machineStateEngine;
    this.machineSamEngine = bundle.machineSamEngine;
    this.interactiveLogonEngine = bundle.interactiveLogonEngine;
    this.networkEngine = bundle.networkEngine;
    this.directoryEngine = bundle.directoryEngine;
    this.authenticationEngine = bundle.authenticationEngine;
    this.machineTrustVault = bundle.machineTrustVault;
    this.kerberosKdcEngine = bundle.kerberosKdcEngine;
    this.kerberosApEngine = bundle.kerberosApEngine;
    this.protocolServiceEngine = bundle.protocolServiceEngine;
    this.ldapServiceEngine = bundle.ldapServiceEngine;
    this.dcLocatorEngine = bundle.dcLocatorEngine;
    this.cldapLocator = bundle.cldapLocator;
    this.rpcEndpointRegistry = bundle.rpcEndpointRegistry;
    this.rpcEngine = bundle.rpcEngine;
    this.domainJoinEngine = bundle.domainJoinEngine;
    this.kerberosTicketCacheService = bundle.kerberosTicketCacheService;
    this.drsuapiClientService = bundle.drsuapiClientService;
    this.httpServiceEngine = bundle.httpServiceEngine;
    this.smbServiceEngine = bundle.smbServiceEngine;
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
    this.lastPersistedRevision = input.providerSnapshot?.revision ?? 0;
    this.disposed = false;
    this.runtimeInitialized = false;
    this.setStatus('mounting');
    this.runtimeOrigin = url.origin;
    url.searchParams.set('hosted', '1');
    url.searchParams.set('labId', this.identity.labId);
    url.searchParams.set('machineId', this.identity.machineId);
    url.searchParams.set('runtimeId', this.identity.runtimeId);
    url.searchParams.set('protocolVersion', String(PROTOCOL_VERSION));

    const machineState = await this.machineStateEngine
      .getProjection(input.labId, input.machine.id)
      .catch(() => undefined);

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
      ...(machineState ? { machineState } : {}),
      ...(input.provisionSteps?.length ? { provisionSteps: input.provisionSteps } : {}),
      ...(input.labCapabilities !== undefined ? { labCapabilities: input.labCapabilities } : {}),
      ...(input.autoLogon ? { autoLogon: input.autoLogon } : {}),
      ...(input.locale ? { locale: input.locale } : {}),
      capabilities: ['provider-snapshot:v1', 'machine-state:legacy-isolated']
    });

    this.machineStateUnsubscribe?.();
    this.machineStateUnsubscribe = this.machineStateEngine.onChange(event => {
      if (!this.identity || !this.runtimeInitialized || this.disposed || !this.port) return;
      if (event.labId !== this.identity.labId || event.machineId !== this.identity.machineId) return;
      try {
        this.send('runtime.machine.sync', { machineState: event.projection });
      } catch {
        // Channel may be closing during teardown
      }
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
      case 'runtime.state.dirty': {
        // A dirty notice names the snapshot revision it precedes. If that
        // snapshot (or a newer one) already persisted, the notice is stale
        // and must not strand the status bar on "unsaved changes".
        const dirtyRevision = (message.payload as { revision?: unknown } | null)?.revision;
        if (typeof dirtyRevision === 'number' && dirtyRevision < this.lastPersistedRevision) return;
        this.setStatus('dirty');
        return;
      }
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
      this.lastPersistedRevision = Math.max(this.lastPersistedRevision, parsed.data.revision);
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
    const handlerContext: RuntimeHandlerContext = {
      identity: this.identity,
      mountedMachineDisplayName: this.mountedMachineDisplayName,
      requestId,
      requestCorrelationId,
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
      protocolServiceEngine: this.protocolServiceEngine,
      ldapServiceEngine: this.ldapServiceEngine,
      dcLocatorEngine: this.dcLocatorEngine,
      cldapLocator: this.cldapLocator,
      domainJoinEngine: this.domainJoinEngine,
      kerberosTicketCacheService: this.kerberosTicketCacheService,
      drsuapiClientService: this.drsuapiClientService,
      httpServiceEngine: this.httpServiceEngine,
      rpcEngine: this.rpcEngine,
      smbServiceEngine: this.smbServiceEngine,
      sendResponse: responsePayload => this.send("runtime.engine.response", responsePayload, requestId),
      getAuthSessionId: () => this.authSessionId,
      setAuthSessionId: id => { this.authSessionId = id; },
      getLdapConnection: () => this.ldapConnection,
      setLdapConnection: conn => { this.ldapConnection = conn; },
      clearLdapConnection: () => this.clearLdapConnection(),
      ensureNetlogonEndpoints: () => this.ensureNetlogonEndpoints(),
      ensureDrsuapiEndpoints: () => this.ensureDrsuapiEndpoints(),
      resolveDomainKeyVaultScope: (labId, domainName, principalSid, principalName) =>
        this.resolveDomainKeyVaultScope(labId, domainName, principalSid, principalName),
      registerDomainLsassSession: (labId, machineId, principalSid, principalName, domainDnsName, domainNetbiosName, tokenSids, authPackage) =>
        this.registerDomainLsassSession(labId, machineId, principalSid, principalName, domainDnsName, domainNetbiosName, tokenSids, authPackage),
      stripHostOnlyDirectoryFields
    };

    if (await handleMachineEngineRequest(handlerContext, parsed.data)) return;
    if (await handleAuthEngineRequest(handlerContext, parsed.data)) return;
    if (await handleSecurityEngineRequest(handlerContext, parsed.data)) return;
    if (await handleProtocolEngineRequest(handlerContext, parsed.data)) {
      if (parsed.data.operation === 'domain.join' || parsed.data.operation === 'domain.leave') {
        void this.machineStateEngine.notifyChanged(this.identity.labId, this.identity.machineId).catch(() => {});
      }
      return;
    }
    if (await handleDirectoryEngineRequest(handlerContext, parsed.data)) {
      if (parsed.data.operation === 'dc.promote') {
        void this.machineStateEngine.notifyChanged(this.identity.labId, this.identity.machineId).catch(() => {});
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

  private requestControl(operation: 'flush' | 'lock' | 'ctrl-alt-del' | 'boot' | 'shutdown' | 'restart' | 'dispose'): Promise<unknown> {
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

  async sendCtrlAltDel(): Promise<void> {
    await this.requestControl('ctrl-alt-del');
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

  async updateConfig(config: { locale?: 'en' | 'zh' }): Promise<void> {
    if (!this.port || !this.runtimeInitialized || this.disposed) return;
    const requestId = crypto.randomUUID();
    await new Promise<void>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error('WinLab Runtime config update timed out.'));
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(requestId, {
        resolve: () => resolve(),
        reject,
        timer
      });
      try {
        this.send('runtime.config.update', config, requestId);
      } catch (error) {
        window.clearTimeout(timer);
        this.pending.delete(requestId);
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  async unmount(options?: { force?: boolean }): Promise<void> {
    const iframe = this.iframe;
    if (!iframe) return;
    const force = Boolean(options?.force);

    // Never remove a live Runtime if its final Host-owned snapshot was not acknowledged,
    // unless force teardown was requested (e.g. lab reset or failed runtime recovery).
    if (!force && this.port && this.runtimeInitialized && !this.disposed) {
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
    if (this.ownsEngineBundle) this.kerberosTicketCacheService.dispose();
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
    this.machineStateUnsubscribe?.();
    this.machineStateUnsubscribe = null;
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
