import { logonGroups } from './LogonTokenFactory';
import { effectiveUserRights } from './TokenPolicy';
import type { LocalSamGroupRecord } from '../../types';

export type UserRights = Record<string, string[]>;
const administrators = 'S-1-5-32-544';
const users = 'S-1-5-32-545';
const backupOperators = 'S-1-5-32-551';
const memberDefaults = [administrators, backupOperators, users];
const controllerDefaults = [administrators, backupOperators, 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550'];

export function interactiveGroups(principalSid: string, supplied: readonly string[],
  aliases: readonly LocalSamGroupRecord[] | null, interactive = true): string[] {
  // A DC resolves BUILTIN in its directory. Member machines resolve it
  // exclusively against their own SAM, even when the SID text is identical.
  const sids = new Set([principalSid, 'S-1-1-0', 'S-1-5-11', ...(interactive ? ['S-1-5-4'] : [])]);
  for (const sid of supplied) {
    if (!aliases || !/^S-1-5-32-/i.test(sid)) sids.add(sid.toUpperCase());
  }
  if (aliases) {
    let size;
    do {
      size = sids.size;
      for (const group of aliases) {
        if (group.members.some(member => sids.has(member.toUpperCase()))) sids.add(group.sid);
      }
    } while (size !== sids.size);
  }
  return [...sids];
}

export class InteractiveLogonPolicy {
  constructor(private readonly read: (machineId: string) => UserRights = () => ({})) {}

  evaluateSecondary(machineId: string, principalSids: readonly string[], type: string, denyOnly: readonly string[] = []) {
    const category: Readonly<Record<string, string>> = {
      Interactive: 'Interactive', Network: 'Network', NetworkCleartext: 'Network',
      Batch: 'Batch', Service: 'Service', RemoteInteractive: 'RemoteInteractive'
    };
    const right = category[type];
    if (!right) return { ok: false, code: 'InvalidLogonType', message: 'Unsupported secondary logon type.' } as const;
    const tokenSids = [...new Set([...principalSids, 'S-1-1-0', 'S-1-5-11', logonGroups[type]])];
    const rights = effectiveUserRights(this.read(machineId));
    const deny = 'SeDeny' + right + 'LogonRight';
    const allow = 'Se' + right + 'LogonRight';
    if (rights[deny]?.some(sid => tokenSids.includes(sid) || denyOnly.includes(sid)))
      return { ok: false, code: 'LogonTypeDenied', userRight: deny, message: 'The requested logon type is denied.' } as const;
    if (!rights[allow]?.some(sid => tokenSids.includes(sid)))
      return { ok: false, code: 'LogonTypeNotAllowed', userRight: allow, message: 'The requested logon type is not granted.' } as const;
    return { ok: true, tokenSids } as const;
  }

  evaluate(machineId: string, tokenSids: readonly string[], controller = false) {
    const rights = this.read(machineId);
    const token = new Set(tokenSids.map(sid => sid.toUpperCase()));
    const matches = (entries: string[]) => entries.some(entry => token.has(entry.replace(/^\*/, '').toUpperCase()));
    const allow = rights.SeInteractiveLogonRight ?? (controller ? controllerDefaults : memberDefaults);
    if (matches(rights.SeDenyInteractiveLogonRight ?? []) || !matches(allow)) {
      return { ok: false, code: 'LOGON_TYPE_NOT_GRANTED', message: 'The requested logon type is not granted.' } as const;
    }
    return { ok: true, isAdmin: token.has(administrators) } as const;
  }
}
