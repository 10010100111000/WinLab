import type { MachineKernel } from '../machine/MachineKernel';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { LsaHive } from './LsaHive';
import { cachedLogonLimit, normalizeAccountPolicyUpdate, validateUserRights,
  type CachedDomainLogonRecord, type LsaAccountPolicyProjection, type LsaUserRights } from './LsaPolicy';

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
  /** Read-only account-policy projection for the guest and for SAM/token
   * evaluation. Mutating the returned copy cannot write the authority. */
  accountPolicy(): LsaAccountPolicyProjection {
    return { ...this.hive.accountPolicy(), cachedLogonsCount: this.cachedLogonPolicyLimit() };
  }
  /** The only account-policy write path. A cachedLogonsCount change goes
   * through the same SECURITY enforcement (trim) as GPO application. */
  updateAccountPolicy(update: Record<string, unknown>): LsaAccountPolicyProjection {
    const { cachedLogonsCount, ...rest } = update ?? {};
    const fields = normalizeAccountPolicyUpdate(rest);
    if (Object.keys(fields).length)
      this.hive.replaceAccountPolicy({ ...this.hive.accountPolicy(), ...fields });
    if (cachedLogonsCount !== undefined) {
      if (typeof cachedLogonsCount !== 'number' || !Number.isFinite(cachedLogonsCount))
        throw new TypeError('Invalid LSA account policy cachedLogonsCount');
      this.applyCachedLogonPolicy(cachedLogonsCount);
    }
    return this.accountPolicy();
  }

  /** User Rights Assignment overrides (copy). Token construction and logon
   * evaluation read this at logon time; issued tokens never change. */
  userRights(): LsaUserRights { return this.hive.userRights(); }
  replaceUserRights(rights: LsaUserRights): LsaUserRights {
    this.hive.replaceUserRights(validateUserRights(rights));
    return this.userRights();
  }
  /** Merge single-right changes (lab fixtures); a null value removes the
   * override so the TokenPolicy default applies again. */
  updateUserRights(update: Record<string, string[] | null>): LsaUserRights {
    const next = this.userRights();
    for (const [name, entries] of Object.entries(update ?? {})) {
      if (entries === null) delete next[name];
      else next[name] = entries;
    }
    return this.replaceUserRights(next);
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
