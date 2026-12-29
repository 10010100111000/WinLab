import type { z } from "zod";
import type { LabRepository } from "../../storage/LabRepository";
import type { KerberosKeyScope, KerberosKeyVault } from "../../storage/KerberosKeyVault";
import type { DirectoryEngine } from "../../engine/directory/DirectoryEngine";
import type { DirectoryAuthenticationEngine } from "../../engine/directory/DirectoryAuthenticationEngine";
import type { DomainJoinEngine } from "../../engine/directory/DomainJoinEngine";
import type { NetworkEngine } from "../../engine/network/NetworkEngine";
import type { ProtocolServiceEngine } from "../../engine/protocol/ProtocolServiceEngine";
import type { DcLocatorEngine } from "../../engine/protocol/DcLocatorEngine";
import type { CldapDcLocator } from "../../engine/protocol/CldapEngine";
import type { LdapBoundConnection, LdapServiceEngine } from "../../engine/protocol/LdapServiceEngine";
import type { KerberosKdcEngine } from "../../engine/protocol/KerberosKdcEngine";
import type { KerberosApEngine } from "../../engine/protocol/KerberosApEngine";
import type { KerberosTicketCacheService } from "../../engine/protocol/KerberosTicketCacheService";
import type { DrsuapiClientService } from "../../engine/protocol/DrsuapiClientService";
import type { HttpServiceEngine } from "../../engine/protocol/HttpServiceEngine";
import type { RpcEngine } from "../../engine/protocol/RpcEngine";
import type { SmbServiceEngine } from "../../engine/protocol/SmbServiceEngine";
import type { LsassAuthPackage, LsassLogonSession, LsassSessionEngine } from "../../engine/security/LsassSessionEngine";
import type { MachineStateEngine } from "../../engine/machine/MachineStateEngine";
import type { MachineSamEngine } from "../../engine/machine/MachineSamEngine";
import type { InteractiveLogonEngine } from "../../engine/security/InteractiveLogonEngine";
import type { RuntimeEngineRequestSchema } from "../protocol";

export type RuntimeEngineRequest = z.infer<typeof RuntimeEngineRequestSchema>;

export interface RuntimeIdentity {
  labId: string;
  machineId: string;
  runtimeId: string;
}

export interface RuntimeHandlerContext {
  readonly identity: RuntimeIdentity;
  readonly mountedMachineDisplayName: string;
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
  readonly protocolServiceEngine: ProtocolServiceEngine;
  readonly ldapServiceEngine: LdapServiceEngine;
  readonly dcLocatorEngine: DcLocatorEngine;
  readonly cldapLocator: CldapDcLocator;
  readonly domainJoinEngine: DomainJoinEngine;
  readonly kerberosTicketCacheService: KerberosTicketCacheService;
  readonly drsuapiClientService: DrsuapiClientService;
  readonly httpServiceEngine: HttpServiceEngine;
  readonly rpcEngine: RpcEngine;
  readonly smbServiceEngine: SmbServiceEngine;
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
    authPackage: LsassAuthPackage
  ): Promise<LsassLogonSession>;
  stripHostOnlyDirectoryFields(value: unknown): unknown;
}
