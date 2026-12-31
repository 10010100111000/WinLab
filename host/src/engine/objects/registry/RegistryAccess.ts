import { srmAccessCheck, subjectFromSids } from '../../security/SecurityReferenceMonitor';

export const RIGHTS = {
  QueryValues: 0x0001, SetValue: 0x0002, CreateSubKey: 0x0004,
  EnumerateSubKeys: 0x0008, Notify: 0x0010, CreateLink: 0x0020,
  Delete: 0x10000, ReadControl: 0x20000, WriteDac: 0x40000, WriteOwner: 0x80000
} as const;
export type RegistryRight = keyof typeof RIGHTS;
export const RIGHT_SETS = {
  FullControl: Object.keys(RIGHTS) as RegistryRight[],
  ReadKey: ['QueryValues', 'EnumerateSubKeys', 'Notify', 'ReadControl'] as RegistryRight[],
  WriteKey: ['SetValue', 'CreateSubKey', 'ReadControl'] as RegistryRight[]
};
export type Ace = { sid: string; type: 'allow' | 'deny'; rights: string[]; inherited?: boolean };
export type SecurityDescriptor = { owner: string; protected: boolean; aces: Ace[] };
/** Caller token facts. `groups` (with SE_GROUP_* attributes) and
 *  `integrityRid` come from the host-issued token projection; the SID
 *  lists remain for internal callers that only carry a principal. */
export type RegistrySubject = {
  principalSid: string; tokenSids: string[]; denyOnlySids?: string[];
  groups?: readonly { sid: string; attributes: number }[];
  integrityRid?: number;
};
export const SYSTEM_SID = 'S-1-5-18';
export const ADMINS_SID = 'S-1-5-32-544';
export const USERS_SID = 'S-1-5-32-545';
export const SYSTEM: RegistrySubject = Object.freeze({
  principalSid: SYSTEM_SID, tokenSids: [SYSTEM_SID], integrityRid: 16384,
  groups: [{ sid: SYSTEM_SID, attributes: 0x7 }]
});
export function rightsMask(rights: readonly string[]): number {
  let mask = 0;
  for (const name of rights) {
    const expanded = Object.prototype.hasOwnProperty.call(RIGHT_SETS, name)
      ? RIGHT_SETS[name as keyof typeof RIGHT_SETS] : [name];
    for (const right of expanded) {
      if (!Object.prototype.hasOwnProperty.call(RIGHTS, right)) throw new TypeError('Unknown registry right: ' + right);
      mask |= RIGHTS[right as RegistryRight];
    }
  }
  return mask;
}
export function defaultDescriptor(sid?: string): SecurityDescriptor {
  if (sid) return { owner: sid, protected: false, aces: [
    { sid, type: 'allow', rights: ['FullControl'] },
    { sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] },
    { sid: ADMINS_SID, type: 'allow', rights: ['FullControl'] }
  ] };
  return { owner: ADMINS_SID, protected: false, aces: [
    { sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] },
    { sid: ADMINS_SID, type: 'allow', rights: ['FullControl'] },
    { sid: USERS_SID, type: 'allow', rights: ['ReadKey'] }
  ] };
}
export function effectiveDescriptor(chain: SecurityDescriptor[]): SecurityDescriptor {
  if (!chain.length) throw new Error('Missing registry security descriptor');
  let boundary = 0;
  for (let i = 0; i < chain.length; i++) if (chain[i].protected) boundary = i;
  const last = chain[chain.length - 1];
  return { owner: last.owner, protected: last.protected,
    aces: chain.slice(boundary).flatMap((sd, i) =>
      sd.aces.map(ace => ({ ...structuredClone(ace), inherited: i !== chain.length - boundary - 1 }))) };
}
/** Registry-key checkpoint of the host SRM (M6): DACL semantics,
 *  deny-only/disabled groups, canonical ACE order and mandatory
 *  integrity NoWriteUp are the SRM's, not re-implemented here.
 *  There is no implicit SYSTEM bypass; SYSTEM must be granted by
 *  the descriptor. Keys carry no explicit label, so the object
 *  label is Medium/NoWriteUp: a Low token cannot write a key. */
export function grantAccess(sd: SecurityDescriptor, subject: RegistrySubject, requested: number): number {
  if (!Number.isSafeInteger(requested) || requested < 0 || (requested & ~rightsMask(['FullControl'])) !== 0)
    throw new TypeError('Invalid registry access mask');
  if (!subject || !subject.principalSid || !Array.isArray(subject.tokenSids))
    throw new TypeError('A caller access token is required');
  const denyOnly = new Set((subject.denyOnlySids ?? []).map(sid => sid.toUpperCase()));
  const srmSubject = subjectFromSids({
    userSid: subject.principalSid,
    groups: subject.groups,
    enabledSids: subject.groups ? undefined
      : subject.tokenSids.filter(sid => !denyOnly.has(sid.toUpperCase())),
    denyOnlySids: subject.groups ? undefined : subject.denyOnlySids,
    integrityRid: subject.integrityRid
  });
  const decision = srmAccessCheck(srmSubject, {
    ownerSid: sd.owner,
    dacl: sd.aces.map(ace => ({ sid: ace.sid, type: ace.type,
      mask: rightsMask(ace.rights), inherited: !!ace.inherited }))
  }, requested, {
    ownerImplicitMask: RIGHTS.ReadControl | RIGHTS.WriteDac,
    writeClassMask: RIGHTS.SetValue | RIGHTS.CreateSubKey | RIGHTS.CreateLink
      | RIGHTS.Delete | RIGHTS.WriteDac | RIGHTS.WriteOwner,
    readClassMask: RIGHTS.QueryValues | RIGHTS.EnumerateSubKeys | RIGHTS.Notify,
    executeClassMask: 0
  });
  if (!decision.granted)
    throw Object.assign(new Error('Access is denied.'), { code: 'AccessDenied' });
  return requested;
}
export function requireHandleAccess(granted: number, requested: number): void {
  if ((granted & requested) !== requested)
    throw Object.assign(new Error('Access is denied.'), { code: 'AccessDenied' });
}
