import { RegistryHive, type HiveState, type RegistryKey } from '../objects/registry/RegistryHive';
import type { RegistryValue } from '../objects/registry/RegistryValue';
import { DEFAULT_LSA_ACCOUNT_POLICY, validateCachedLogon, validateStoredAccountPolicy,
  validateUserRights, validLsaSecretName, type CachedDomainLogonRecord,
  type LsaAccountPolicy, type LsaUserRights } from './LsaPolicy';

/**
 * Dedicated LSA persistence over os.registry.security; NO second os.lsa slice.
 * WinLab\LSA is an explicitly simulated logical layout, NOT native Policy,
 * NL$ cache slots, or undocumented Windows binary SECURITY structures.
 * Only LsaProvider/host engines can write these records. REG APIs cannot.
 */
export class LsaHive {
  private readonly hive: RegistryHive;
  private readonly root = ['WinLab', 'LSA'];
  constructor(readonly state: HiveState, dirty: () => void, now: () => number) {
    this.hive = new RegistryHive(state, dirty, now);
  }

  private find(parts: readonly string[], create = false): string | undefined {
    let parent = '0';
    for (const part of [...this.root, ...parts]) {
      const next = this.hive.find(parent, part);
      if (next === undefined && !create) return undefined;
      parent = next ?? this.hive.create(parent, part);
    }
    return parent;
  }

  private value(parts: string[], name: string): RegistryValue | undefined {
    const id = this.find(parts);
    return id === undefined ? undefined : this.hive.query(id, name);
  }

  private set(parts: string[], name: string, value: RegistryValue): void {
    const id = this.find(parts, true)!;
    const existing = this.hive.query(id, name);
    if (existing && JSON.stringify(existing) === JSON.stringify(value)) return;
    this.hive.set(id, name, value);
  }

  /** Effective cached-logon count policy, owned by the SECURITY container.
   * Absent means the Windows default of 10. */
  cachedLogonPolicyLimit(): number {
    const stored = this.value(['Policy'], 'CachedLogonsCount');
    if (!stored) return 10;
    if (stored.type !== 'REG_DWORD' || typeof stored.data !== 'number')
      throw new Error('Corrupt LSA cached-logon policy.');
    return Math.max(0, Math.min(50, Math.trunc(stored.data)));
  }

  replaceCachedLogonPolicyLimit(limit: number): void {
    this.set(['Policy'], 'CachedLogonsCount',
      {type:'REG_DWORD', data:Math.max(0, Math.min(50, Math.trunc(limit)))});
  }

  /** Local account (password/lockout) policy, owned by SECURITY. Absent
   * means the defaults; the guest os.security slice is never consulted. */
  accountPolicy(): LsaAccountPolicy {
    const stored = this.value(['Policy'], 'AccountPolicy');
    if (!stored) return { ...DEFAULT_LSA_ACCOUNT_POLICY };
    if (stored.type !== 'REG_SZ') throw new Error('Corrupt LSA account policy type.');
    return validateStoredAccountPolicy(JSON.parse(stored.data));
  }

  replaceAccountPolicy(policy: LsaAccountPolicy): void {
    const checked = validateStoredAccountPolicy(policy);
    this.set(['Policy'], 'AccountPolicy', {type:'REG_SZ', data:JSON.stringify(checked)});
  }

  /** User Rights Assignment overrides, owned by SECURITY. Absent means no
   * overrides (TokenPolicy defaults apply at logon/token construction). */
  userRights(): LsaUserRights {
    const stored = this.value(['Policy'], 'UserRights');
    if (!stored) return {};
    if (stored.type !== 'REG_SZ') throw new Error('Corrupt LSA user rights type.');
    return validateUserRights(JSON.parse(stored.data));
  }

  replaceUserRights(rights: LsaUserRights): void {
    const checked = validateUserRights(rights);
    this.set(['Policy'], 'UserRights', {type:'REG_SZ', data:JSON.stringify(checked)});
  }

  cachedLogons(): CachedDomainLogonRecord[] {
    const stored = this.value(['CachedDomainLogons'], 'Records');
    if (!stored) return [];
    if (stored.type !== 'REG_SZ') throw new Error('Corrupt LSA cached-logon record type.');
    const decoded: unknown = JSON.parse(stored.data);
    if (!Array.isArray(decoded) || decoded.length > 50)
      throw new Error('Corrupt LSA cached-logon record count.');
    return decoded.map(validateCachedLogon);
  }

  replaceCachedLogons(records: CachedDomainLogonRecord[]): void {
    if (records.length > 50) throw new RangeError('Too many cached domain logons.');
    const checked = records.map(validateCachedLogon);
    this.set(['CachedDomainLogons'], 'Records', {type:'REG_SZ', data:JSON.stringify(checked)});
  }

  /** Each named secret is one atomic authenticated envelope: 12-byte IV,
   * then AES-GCM ciphertext+tag. No plaintext or reusable NTLM material. */
  sealedSecret(name: string): Uint8Array | null {
    const stored = this.value(['Secrets', validLsaSecretName(name)], 'Envelope');
    if (!stored) return null;
    if (stored.type !== 'REG_BINARY' || stored.data.length < 29)
      throw new Error('Corrupt LSA secret envelope.');
    return Uint8Array.from(stored.data);
  }

  replaceSealedSecret(name: string, envelope: Uint8Array): void {
    validLsaSecretName(name);
    if (!(envelope instanceof Uint8Array) || envelope.length < 29 || envelope.length > 65_565)
      throw new TypeError('Invalid LSA encrypted envelope.');
    this.set(['Secrets', name], 'Envelope', {type:'REG_BINARY', data:Array.from(envelope)});
  }

  deleteSealedSecret(name: string): boolean {
    const id = this.find(['Secrets', validLsaSecretName(name)]);
    if (id === undefined) return false;
    const key: RegistryKey = this.hive.read(id);
    for (const item of key.values) this.hive.deleteValue(id, item.name);
    this.hive.deleteKey(id);
    return true;
  }
}
