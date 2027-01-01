import type { LabRepository } from "../../../storage/LabRepository";
import type { KerberosKeyScope, KerberosKeyVault } from "../../../storage/KerberosKeyVault";
import type { DirectoryEngine } from "../../directory/DirectoryEngine";
import type { DirectoryAuthenticationEngine } from "../../directory/DirectoryAuthenticationEngine";
import type { DomainJoinEngine } from "../../directory/DomainJoinEngine";
import type { NetworkEngine } from "../../network/NetworkEngine";
import type { DnsServiceEngine } from "../../protocol/DnsServiceEngine";
import type { DcLocatorEngine } from "../../protocol/DcLocatorEngine";
import type { CldapDcLocator } from "../../protocol/CldapEngine";
import type { LdapBoundConnection, LdapServiceEngine } from "../../protocol/LdapServiceEngine";
import type { KerberosKdcEngine } from "../../protocol/KerberosKdcEngine";
import type { KerberosApEngine } from "../../protocol/KerberosApEngine";
import type { KerberosTicketCacheService } from "../../protocol/KerberosTicketCacheService";
import type { DrsuapiClientService } from "../../protocol/DrsuapiClientService";
import type { HttpServiceEngine } from "../../protocol/HttpServiceEngine";
import type { RpcEngine } from "../../protocol/RpcEngine";
import type { SmbServiceEngine } from "../../protocol/SmbServiceEngine";
import type { DhcpServiceEngine } from "../../protocol/DhcpServiceEngine";
import type { WorkgroupSmbEngine } from "../../protocol/WorkgroupSmbEngine";
import type { LsassAuthPackage, LsassLogonSession, LsassSessionEngine } from "../../security/LsassSessionEngine";
import type { MachineKernel } from "../../machine/MachineKernel";
import type { LabWorld } from "../LabWorld";
import type { MachineStateEngine } from "../../machine/MachineStateEngine";
import type { MachineSamEngine } from "../../machine/MachineSamEngine";
import type { InteractiveLogonEngine } from "../../security/InteractiveLogonEngine";

export interface RuntimeEngineRequest {
  engine: 'network' | 'directory' | 'protocol' | 'auth' | 'security' | 'machine';
  operation: string;
  target?: {
    machineId?: string;
    domainId?: string;
    domainName?: string;
    serviceInstanceId?: string;
    server?: string;
  };
  arguments: Record<string, unknown>;
}

export interface RuntimeIdentity {
  labId: string;
  machineId: string;
  runtimeId: string;
}

export interface RuntimeHandlerContext {
  readonly identity: RuntimeIdentity;
  readonly mountedMachineDisplayName: string;
  cachedInteractiveLogon(args: Record<string, unknown>): Promise<unknown>;
  readonly machine?: MachineKernel;
  /** Whole lab topology, for cross-machine protocol clients (remote.*). */
  readonly world?: LabWorld;
  readonly requestId: string | undefined;
  readonly requestCorrelationId: string;
  readonly repository: LabRepository;
  readonly kerberosKeyVault: KerberosKeyVault;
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
  readonly domainJoinEngine: DomainJoinEngine;
  readonly kerberosTicketCacheService: KerberosTicketCacheService;
  readonly drsuapiClientService: DrsuapiClientService;
  readonly httpServiceEngine: HttpServiceEngine;
  readonly rpcEngine: RpcEngine;
  readonly smbServiceEngine: SmbServiceEngine;
  readonly dhcpServiceEngine?: DhcpServiceEngine;
  readonly workgroupSmbEngine?: WorkgroupSmbEngine;
  /** Generic TCP HTTP fetch to a kernel port binding (teaching HTTP
   *  service on a non-80 port); routing/firewall/listener all apply. */
  httpFetch?(args: { serverAddress: string; port: number; method?: string; path?: string }):
    Promise<{ ok: boolean; statusCode?: number; body?: string; code?: string; error?: string }>;
  sendResponse(payload: unknown): void;
  getAuthSessionId(): string | null;
  setAuthSessionId(id: string | null): void;
  getLdapConnection(): LdapBoundConnection | null;
  setLdapConnection(conn: LdapBoundConnection | null): void;
  clearLdapConnection(): Promise<void>;
  ensureNetlogonEndpoints(): Promise<void>;
  ensureDrsuapiEndpoints(): Promise<void>;
  resolveDomainKeyVaultScope(
    labId: string,
    domainName: string,
    principalSid: string,
    principalName: string
  ): Promise<KerberosKeyScope | undefined>;
  registerDomainLsassSession(
    labId: string,
    machineId: string,
    principalSid: string,
    principalName: string,
    domainDnsName: string,
    domainNetbiosName: string | undefined,
    tokenSids: string[],
    authPackage: LsassAuthPackage,
    primaryGroupSid?: string
  ): LsassLogonSession;
  stripHostOnlyDirectoryFields(value: unknown): unknown;
}
