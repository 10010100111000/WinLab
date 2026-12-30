import type { DirectoryObjectRecord, DomainState, LabRecord } from '../../types';

/**
 * Resolve the DC computer account that owns a service principal. Every SPN
 * registered on a DC's computer account (LDAP, CIFS, HOST, GC, ...) is
 * encrypted with that one computer-account key, so the controller key path
 * must not be limited to CIFS: a TGS request for ldap/<dc-fqdn> resolves to
 * the same account and key. The legacy cifs/<fqdn> form stays accepted even
 * where a promotion path did not register it explicitly.
 */
export function controllerCifsMachine(
  lab: LabRecord, domain: DomainState, account: DirectoryObjectRecord, spn: string
): string | undefined {
  const fqdn = account.attributes.dNSHostName?.[0]?.value;
  const registered = (account.attributes.servicePrincipalName ?? [])
    .some(value => value.type === 'string' && value.value.toLowerCase() === spn.toLowerCase());
  if (account.lifecycle !== 'live' || !account.objectClasses.includes('computer')
    || typeof fqdn !== 'string'
    || (!registered && spn.toLowerCase() !== 'cifs/' + fqdn.toLowerCase())) return undefined;
  const control = account.attributes.userAccountControl?.[0]?.value;
  if (typeof control !== 'number' || (control & 0x2002) !== 0x2000) return undefined;

  const state = lab.runtimeState;
  const partitionId = state.forests[domain.forestId]?.configurationPartitionId;
  if (!partitionId) return undefined;
  const controllers = Object.values(state.domainControllers).filter(dc => {
    const runtime = state.machines[dc.machineId];
    const facts = state.machineCapabilities[dc.machineId];
    if (dc.domainId !== domain.id || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running'
      || runtime?.powerState !== 'running' || runtime.bootState !== 'ready' || facts?.windowsServices.NTDS !== 'running') return false;

    const replicas = Object.values(state.directoryReplicas).filter(replica => replica.domainControllerId === dc.id
      && replica.partitionId === partitionId && replica.mode === 'writable');
    if (replicas.length !== 1) return false;
    const server = replicas[0].objects[dc.serverObjectId];
    const reference = server?.attributes.serverReference?.[0]?.value;
    return server?.lifecycle === 'live' && typeof reference === 'string'
      && reference.toLowerCase() === account.distinguishedName.toLowerCase();
  });
  return controllers.length === 1 ? controllers[0].machineId : undefined;
}

/** Stable identifier for the controller's service key in the Host vault. */
export function controllerCifsKeyId(domain: DomainState, account: DirectoryObjectRecord): string {
  return 'dc-cifs-' + domain.domainGuid + '-' + account.objectGuid;
}
