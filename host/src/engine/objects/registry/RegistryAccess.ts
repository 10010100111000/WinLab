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
export type RegistrySubject = { principalSid: string; tokenSids: string[]; denyOnlySids?: string[] };
export const SYSTEM_SID = 'S-1-5-18';
export const ADMINS_SID = 'S-1-5-32-544';
export const USERS_SID = 'S-1-5-32-545';
export const SYSTEM: RegistrySubject = Object.freeze({ principalSid: SYSTEM_SID, tokenSids: [SYSTEM_SID] });
const fold = (sid: string) => sid.toUpperCase();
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
/** Evaluate requested rights against token group attributes and the DACL.
 * A deny-only group participates in denies, never allows. There is no
 * implicit SYSTEM bypass; SYSTEM must be granted by the descriptor. */
export function grantAccess(sd: SecurityDescriptor, subject: RegistrySubject, requested: number): number {
  if (!Number.isSafeInteger(requested) || requested < 0 || (requested & ~rightsMask(['FullControl'])) !== 0)
    throw new TypeError('Invalid registry access mask');
  if (!subject || !subject.principalSid || !Array.isArray(subject.tokenSids))
    throw new TypeError('A caller access token is required');
  const token = new Set([subject.principalSid, ...subject.tokenSids].map(fold));
  const denyOnly = new Set((subject.denyOnlySids ?? []).map(fold));
  let remaining = requested;
  if (fold(subject.principalSid) === fold(sd.owner))
    remaining &= ~(RIGHTS.ReadControl | RIGHTS.WriteDac);
  for (const ace of sd.aces) {
    if (!token.has(fold(ace.sid))) continue;
    const bits = rightsMask(ace.rights);
    if (ace.type === 'deny' && (bits & remaining)) throw Object.assign(new Error('Access is denied.'), { code: 'AccessDenied' });
    if (ace.type === 'allow' && !denyOnly.has(fold(ace.sid))) remaining &= ~bits;
  }
  if (remaining) throw Object.assign(new Error('Access is denied.'), { code: 'AccessDenied' });
  return requested;
}
export function requireHandleAccess(granted: number, requested: number): void {
  if ((granted & requested) !== requested)
    throw Object.assign(new Error('Access is denied.'), { code: 'AccessDenied' });
}
