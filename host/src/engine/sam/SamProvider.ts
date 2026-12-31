import { RegistryEngine, type RegistryCaller } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';

/**
 * Controlled HKLM\SAM registry view over the SAM hive container. Reads go
 * through the registry engine as SYSTEM (the container root DACL is
 * SYSTEM-only); ordinary registry writes into SAM/SECURITY are rejected by
 * the engine, so account data can only change through SAMR operations.
 * Credential values are never exposed through this view.
 */
export class SamProvider {
  private readonly caller: RegistryCaller = { subject: SYSTEM, userSid: null };
  constructor(private readonly registry: RegistryEngine) {}

  listUserNames(): string[] {
    try {
      return this.registry.listSubKeys('HKLM\\SAM\\Domains\\Account\\Users\\Names', this.caller).sort();
    } catch { return []; }
  }
  userRidHex(name: string): string | null {
    const found = this.listUserNames().find(n => n.toLowerCase() === name.toLowerCase());
    if (!found) return null;
    const value = this.registry.getValue(
      'HKLM\\SAM\\Domains\\Account\\Users\\Names\\' + found, '', this.caller);
    return value && typeof value.data === 'string' ? value.data : null;
  }
  userField(name: string, field: string): string | number | null {
    if (/^(NtHash|NtPasswordHistory|LegacyCredentialRef|LegacyPasswordHistory)$/i.test(field)) return null;
    const rid = this.userRidHex(name);
    if (!rid) return null;
    const value = this.registry.getValue(
      'HKLM\\SAM\\Domains\\Account\\Users\\' + rid, field, this.caller);
    return value && (typeof value.data === 'string' || typeof value.data === 'number') ? value.data : null;
  }
  machineSid(): string | null {
    const value = this.registry.getValue('HKLM\\SAM\\Domains\\Account', 'MachineSid', this.caller);
    return value && typeof value.data === 'string' ? value.data : null;
  }
}
