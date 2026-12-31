import type { MachineKernel } from '../machine/MachineKernel';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { LsaHive } from './LsaHive';
import { cachedLogonLimit, type CachedDomainLogonRecord } from './LsaPolicy';

/** Only this host service owns the simulated HKLM\SECURITY LSA data.
 * Regular RegistryEngine access is DACL protected, read-redacted and
 * write-rejected, including pre-opened handles. */
export class LsaProvider {
  private readonly hive: LsaHive;
  constructor(machine: MachineKernel) {
    this.hive = new LsaHive(ensureRegistryState(machine).security,
      () => machine.markPluginStateDirty(), () => machine.clock.now().getTime());
  }

  cachedDomainLogons(): CachedDomainLogonRecord[] {
    return this.hive.cachedLogons();
  }
  cachedLogonCount(): number { return this.cachedDomainLogons().length; }
  /** The effective cache-count policy lives in SECURITY, not guest state.
   * Winlogon reports the GPO/local effective value; host logon enforces it. */
  cachedLogonPolicyLimit(): number { return this.hive.cachedLogonPolicyLimit(); }
  applyCachedLogonPolicy(maximum: number): number {
    const limit = cachedLogonLimit(maximum);
    this.hive.replaceCachedLogonPolicyLimit(limit);
    return this.trimCachedDomainLogons(limit);
  }
  trimCachedDomainLogons(maximum: number): number {
    const list = this.cachedDomainLogons();
    const limit = cachedLogonLimit(maximum);
    if (list.length > limit) this.hive.replaceCachedLogons(list.slice(0, limit));
    return Math.min(list.length, limit);
  }
  putCachedDomainLogon(record: CachedDomainLogonRecord, maximum: number): void {
    const max = cachedLogonLimit(maximum);
    if (max === 0) { this.trimCachedDomainLogons(0); return; }
    const previous = this.cachedDomainLogons();
    const filtered = previous.filter(item => !(item.domainDnsName === record.domainDnsName &&
      (item.principalSid.toUpperCase() === record.principalSid.toUpperCase() ||
       item.principalName === record.principalName)));
    this.hive.replaceCachedLogons([record, ...filtered].slice(0, max));
  }
  /** Internal host-only method: verified cached logon updates LRU order. */
  touchCachedDomainLogon(record: CachedDomainLogonRecord, when: number): void {
    const previous = this.cachedDomainLogons();
    const index = previous.findIndex(item => item.domainDnsName === record.domainDnsName &&
      item.principalSid.toUpperCase() === record.principalSid.toUpperCase());
    if (index < 0) return;
    const item = {...previous[index], lastUsed:when};
    previous.splice(index, 1);
    this.hive.replaceCachedLogons([item, ...previous]);
  }

  /** Encrypted secret envelope access for LsaSecretStore only. Do not expose
   * this provider through the desktop context or the guest registry API. */
  sealedServiceSecret(name: string): Uint8Array | null { return this.hive.sealedSecret(name); }
  putSealedServiceSecret(name: string, value: Uint8Array): void { this.hive.replaceSealedSecret(name, value); }
  deleteSealedServiceSecret(name: string): boolean { return this.hive.deleteSealedSecret(name); }
}
