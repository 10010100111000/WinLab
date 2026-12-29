import type { LabRepository } from '../storage/LabRepository';
import { SecretVault } from '../storage/SecretVault';
import { KerberosKeyVault } from '../storage/KerberosKeyVault';
import { MachineTrustVault } from '../storage/MachineTrustVault';
import { DirectoryEngine } from '../engine/directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../engine/directory/DirectoryAuthenticationEngine';
import { DomainJoinEngine } from '../engine/directory/DomainJoinEngine';
import { NetworkEngine } from '../engine/network/NetworkEngine';
import { ProtocolServiceEngine } from '../engine/protocol/ProtocolServiceEngine';
import { DcLocatorEngine } from '../engine/protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../engine/protocol/CldapEngine';
import { RpcEndpointRegistry, RpcEngine } from '../engine/protocol/RpcEngine';
import { LdapServiceEngine } from '../engine/protocol/LdapServiceEngine';
import { KerberosKdcEngine } from '../engine/protocol/KerberosKdcEngine';
import { KerberosApEngine } from '../engine/protocol/KerberosApEngine';
import { KerberosTicketCacheService } from '../engine/protocol/KerberosTicketCacheService';
import { DrsuapiClientService } from '../engine/protocol/DrsuapiClientService';
import { HttpServiceEngine } from '../engine/protocol/HttpServiceEngine';
import { SmbServiceEngine } from '../engine/protocol/SmbServiceEngine';
import { LsassSessionEngine } from '../engine/security/LsassSessionEngine';
import { MachineStateEngine } from '../engine/machine/MachineStateEngine';
import { MachineSamEngine } from '../engine/machine/MachineSamEngine';
import { InteractiveLogonEngine } from '../engine/security/InteractiveLogonEngine';

export interface LabEngineBundle {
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
  readonly protocolServiceEngine: ProtocolServiceEngine;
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
}

/**
 * Instantiates the Lab-scoped authoritative engines once so multiple
 * keep-alive machine runtimes share the same network, directory, KDC,
 * RPC registry, and vaults without recreating them on tab switches.
 */
export function createLabEngineBundle(
  repository: LabRepository,
  lsassSessionEngine: LsassSessionEngine = new LsassSessionEngine()
): LabEngineBundle {
  const secretVault = new SecretVault();
  const kerberosKeyVault = new KerberosKeyVault();
  const machineTrustVault = new MachineTrustVault();
  const machineStateEngine = new MachineStateEngine(repository);
  const machineSamEngine = new MachineSamEngine(repository, secretVault, lsassSessionEngine);
  const networkEngine = new NetworkEngine(repository);
  const directoryEngine = new DirectoryEngine(repository, secretVault);
  const authenticationEngine = new DirectoryAuthenticationEngine(
    repository, secretVault, undefined, undefined, kerberosKeyVault
  );
  const kerberosKdcEngine = new KerberosKdcEngine(
    repository, networkEngine, kerberosKeyVault, undefined, undefined, machineTrustVault
  );
  const kerberosApEngine = new KerberosApEngine(repository, kerberosKeyVault);
  const protocolServiceEngine = new ProtocolServiceEngine(repository, networkEngine);
  const ldapServiceEngine = new LdapServiceEngine(
    repository, networkEngine, directoryEngine, authenticationEngine, undefined, { kerberosAp: kerberosApEngine }
  );
  const dcLocatorEngine = new DcLocatorEngine(protocolServiceEngine);
  const cldapLocator = new CldapDcLocator(dcLocatorEngine, new CldapEngine(repository, networkEngine));
  const rpcEndpointRegistry = new RpcEndpointRegistry();
  const rpcEngine = new RpcEngine(networkEngine, rpcEndpointRegistry);
  const domainJoinEngine = new DomainJoinEngine(repository, cldapLocator, authenticationEngine, machineTrustVault);
  const kerberosTicketCacheService = new KerberosTicketCacheService(repository, cldapLocator, kerberosKdcEngine);
  const interactiveLogonEngine = new InteractiveLogonEngine(
    machineStateEngine, machineSamEngine, kerberosTicketCacheService, lsassSessionEngine
  );
  const drsuapiClientService = new DrsuapiClientService(rpcEngine, kerberosTicketCacheService);
  const httpServiceEngine = new HttpServiceEngine(
    repository, networkEngine, kerberosApEngine, kerberosTicketCacheService
  );
  const smbServiceEngine = new SmbServiceEngine(
    repository, networkEngine, kerberosApEngine, kerberosTicketCacheService,
    undefined, undefined, directoryEngine
  );

  return {
    secretVault,
    kerberosKeyVault,
    machineTrustVault,
    lsassSessionEngine,
    machineStateEngine,
    machineSamEngine,
    interactiveLogonEngine,
    networkEngine,
    directoryEngine,
    authenticationEngine,
    kerberosKdcEngine,
    kerberosApEngine,
    protocolServiceEngine,
    ldapServiceEngine,
    dcLocatorEngine,
    cldapLocator,
    rpcEndpointRegistry,
    rpcEngine,
    domainJoinEngine,
    kerberosTicketCacheService,
    drsuapiClientService,
    httpServiceEngine,
    smbServiceEngine
  };
}
