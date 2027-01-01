import { GroupAttributes, PrivilegeAttributes, isEnabledGroup,
  type AccessToken, type TokenGroup } from './TokenManager';

/**
 * Host Security Reference Monitor (M6): the single access-check entry
 * for the checkpoints the labs touch (file, registry key, service,
 * process and directory objects). Callers translate their object
 * descriptor into ACE masks and a requested mask; the SRM owns the
 * semantics:
 *
 * - DACL walk in canonical Windows order (explicit deny, explicit
 *   allow, inherited deny, inherited allow; stable within a class),
 *   shrinking RemainingAccess bit by bit. A matching deny that
 *   intersects the still-unsatisfied remainder denies at once; the
 *   check grants as soon as the remainder reaches zero, so a later
 *   ACE is never read. `order: 'stored'` walks the list as written
 *   (the Lab 16 observer demos teach exactly that distinction).
 * - `evaluation: 'accumulate'` is the AD DS directory walk: stored
 *   order over the whole DACL, owner implicit bits granted before
 *   the walk (a later deny cannot take them back), a deny records
 *   only bits not already granted and a later allow cannot grant
 *   bits already denied, so a partial deny still lets the remaining
 *   bits be granted by later ACEs. Object-type GUID ACEs apply only
 *   when their GUID is on the caller-supplied property path
 *   (`objectTypeGuids`); an ACE without a GUID applies to the whole
 *   object.
 * - A deny-only group (SE_GROUP_USE_FOR_DENY_ONLY) matches deny ACEs
 *   and never allow ACEs. A disabled group (present without
 *   SE_GROUP_ENABLED, not deny-only) matches neither.
 * - Mandatory Integrity Control before the DACL and before owner
 *   implicit rights: a token below the object's mandatory label
 *   (unlabeled objects are Medium, policy NoWriteUp) is blocked for
 *   the access classes the label policy names (NW write, NR read,
 *   NX execute). READ_CONTROL is not a read-data access.
 * - Owner implicit READ_CONTROL/WRITE_DAC (configurable mask).
 * - Privilege overrides (backup/restore intent, traverse bypass,
 *   SeDebugPrivilege) are a fallback: they grant only when the
 *   MIC/DACL check denied, and only then is the privilege reported
 *   in `privilegesUsed` so the caller can mark SE_PRIVILEGE_USED_FOR_ACCESS
 *   on the real token. A privilege that was not needed is not marked.
 * - MAXIMUM_ALLOWED computes the granted set instead: allow bits
 *   accumulate, deny bits block only bits not yet granted.
 *
 * This is not a complete SRM kernel simulation: no SACL generation
 * (auditing stays with the object engines) and no restricted-token
 * second pass. Directory objects reach the SRM through the thin
 * adapter in `directory/access-check.ts`, which owns the directory
 * descriptor shape (NULL DACL fail-closed, PRINCIPAL SELF and
 * OWNER RIGHTS trustee translation) and delegates the walk itself.
 */

export const READ_CONTROL = 0x00020000;
export const WRITE_DAC = 0x00040000;
export const WRITE_OWNER = 0x00080000;
export const DELETE_ACCESS = 0x00010000;
export const MAXIMUM_ALLOWED = 0x02000000;
export const ADMINISTRATORS_SID = 'S-1-5-32-544';
export const MEDIUM_INTEGRITY_RID = 8192;

export const MandatoryPolicy = { NoWriteUp: 0x1, NoReadUp: 0x2, NoExecuteUp: 0x4 } as const;

/** Generic-access mappings per object type (MapGenericMask). The
 *  directory mapping is the AD DS one: GenericRead expands to
 *  READ_CONTROL|LIST_CHILDREN|READ_PROPERTY|LIST_OBJECT, GenericWrite
 *  to READ_CONTROL|SELF|WRITE_PROPERTY, GenericExecute to
 *  READ_CONTROL|LIST_CHILDREN and GenericAll to every directory
 *  right (0xf01ff). */
export const GENERIC_MAPPINGS = {
  file: { read: 0x120089, write: 0x120116, execute: 0x1200a0, all: 0x1f01ff },
  registry: { read: 0x20019, write: 0x20006, execute: 0x20019, all: 0xf003f },
  service: { read: 0x2008d, write: 0x20002, execute: 0x20170, all: 0xf01ff },
  directory: { read: 0x20094, write: 0x20028, execute: 0x20004, all: 0xf01ff }
} as const;
export type GenericObjectType = keyof typeof GENERIC_MAPPINGS;

export function mapGenericMask(mask: number, objectType: GenericObjectType = 'file'): number {
  const map = GENERIC_MAPPINGS[objectType] ?? GENERIC_MAPPINGS.file;
  let out = mask & 0x0fffffff;
  if (mask & 0x80000000) out |= map.read;
  if (mask & 0x40000000) out |= map.write;
  if (mask & 0x20000000) out |= map.execute;
  if (mask & 0x10000000) out |= map.all;
  return out >>> 0;
}

export interface SrmSubject {
  userSid: string;
  groups: readonly TokenGroup[];
  privileges?: readonly { name: string; attributes: number }[];
  integrityRid: number;
}

export interface SrmAce {
  sid: string;
  type: 'allow' | 'deny';
  mask: number;
  inheritOnly?: boolean;
  inherited?: boolean;
  /** Object-type (property / property-set / class / extended-right)
   *  GUID this ACE is scoped to. Absent means the whole object. The
   *  ACE applies only when the GUID is in `options.objectTypeGuids`. */
  objectTypeGuid?: string;
}

export interface SrmDescriptor {
  ownerSid?: string | null;
  /** null is a NULL DACL (grants everything); [] is an empty DACL. */
  dacl: readonly SrmAce[] | null;
  /** Mandatory label RID; absent means Medium. */
  integrityRid?: number;
  /** SYSTEM_MANDATORY_LABEL policy bits; absent means NoWriteUp. */
  integrityPolicy?: number;
}

export interface SrmPrivilegeOverride {
  name: string;
  /** Requested bits this privilege may grant when the DACL denies. */
  mask: number;
}

export interface SrmOptions {
  order?: 'canonical' | 'stored';
  /** 'remaining' (default) is the kernel walk: a matching deny that
   *  intersects the unsatisfied remainder denies at once and the
   *  walk stops as soon as the remainder is granted. 'accumulate'
   *  is the AD DS directory walk described at the top of this file:
   *  the whole DACL is walked in stored order, granted and denied
   *  bits accumulate, and the trace `matched` flag means the ACE
   *  newly granted or newly denied at least one requested bit. */
  evaluation?: 'remaining' | 'accumulate';
  /** GUIDs on the requested property path (class, property set,
   *  attribute, extended right). GUID-scoped ACEs apply only when
   *  their `objectTypeGuid` is in this set. */
  objectTypeGuids?: readonly string[];
  genericObjectType?: GenericObjectType;
  /** Bits the owner holds implicitly. Default READ_CONTROL|WRITE_DAC. */
  ownerImplicitMask?: number;
  /** Grant READ_CONTROL when the owner SID is any token group
   *  (enabled or deny-only): a filtered administrator can still read
   *  the DACL of an Administrators-owned file. File checkpoint only. */
  ownerGroupReadControl?: boolean;
  /** Bits an enabled token group that owns the object holds
   *  implicitly (service objects are usually owned by the
   *  Administrators group; a deny-only group does not qualify). */
  ownerGroupImplicitMask?: number;
  /** Bits an enabled Administrators group holds when the DACL walk
   *  ends without a deny decision. File checkpoint only. */
  administratorsImplicitMask?: number;
  privilegeOverrides?: readonly SrmPrivilegeOverride[];
  /** Access-class masks for MIC. Defaults are the file classes. */
  writeClassMask?: number;
  readClassMask?: number;
  executeClassMask?: number;
  /** Effective-access calculation only: integrity is not part of it. */
  skipMandatoryCheck?: boolean;
}

export interface SrmTraceEntry {
  index: number;
  type: 'allow' | 'deny';
  sid: string;
  mask: number;
  matched: boolean;
  remainingBefore?: number;
  remainingAfter?: number;
  granted?: number;
  outcome: 'deny' | 'grant' | 'partial' | 'no-intersect' | 'allow' | 'skip';
}

export interface SrmDecision {
  granted: boolean;
  grantedMask: number;
  remainingMask: number;
  /** Alias kept for the Lab 16 observer trace shape. */
  remaining: number;
  decidedAt: number;
  deniedByAceIndex?: number;
  mandatoryDenied: boolean;
  privilegesUsed: string[];
  reason: 'granted' | 'denied' | 'mandatory-integrity' | 'privilege' | 'null-dacl';
  trace: SrmTraceEntry[];
  /** Set by the desktop entry when the token view was not issued. */
  code?: string;
}

// File access classes: write data/append/write EA/write attributes/
// delete/write DAC/write owner; read data/read EA/read attributes;
// execute/traverse. READ_CONTROL belongs to no class.
const FILE_WRITE_CLASS = 0x2 | 0x4 | 0x10 | 0x100 | DELETE_ACCESS | WRITE_DAC | WRITE_OWNER;
const FILE_READ_CLASS = 0x1 | 0x8 | 0x80;
const FILE_EXECUTE_CLASS = 0x20;

const fold = (sid: string) => sid.toUpperCase();

export function subjectFromToken(token: AccessToken): SrmSubject {
  return {
    userSid: token.userSid,
    groups: token.groups,
    privileges: token.privileges,
    integrityRid: token.integrityRid
  };
}

/** Subject for a hypothetical/effective-access calculation or an
 *  adapter that only carries SID lists. Disabled SIDs are present in
 *  the group list without SE_GROUP_ENABLED, so they match nothing. */
export function subjectFromSids(input: {
  userSid: string;
  enabledSids?: readonly string[];
  denyOnlySids?: readonly string[];
  disabledSids?: readonly string[];
  groups?: readonly TokenGroup[];
  privileges?: readonly { name: string; attributes: number }[];
  integrityRid?: number;
}): SrmSubject {
  const groups: TokenGroup[] = input.groups ? [...input.groups] : [
    ...(input.enabledSids ?? []).map(sid => ({
      sid, attributes: GroupAttributes.SE_GROUP_ENABLED | GroupAttributes.SE_GROUP_ENABLED_BY_DEFAULT
    })),
    ...(input.denyOnlySids ?? []).map(sid => ({
      sid, attributes: GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY
    })),
    ...(input.disabledSids ?? []).map(sid => ({
      sid, attributes: GroupAttributes.SE_GROUP_ENABLED_BY_DEFAULT
    }))
  ];
  return {
    userSid: input.userSid,
    groups,
    privileges: input.privileges ?? [],
    integrityRid: input.integrityRid ?? MEDIUM_INTEGRITY_RID
  };
}

/** SIDs whose token/PAC group attributes carry
 *  SE_GROUP_USE_FOR_DENY_ONLY. Adapters that carry SID lists plus a
 *  deny-only list (directory sessions, DRSUAPI bind state) derive
 *  that list from the real group attributes through here, so the
 *  attribute bit is interpreted in exactly one place. */
export function denyOnlySidsFromGroups(
  groups: readonly { sid: string; attributes: number }[] | undefined
): string[] {
  return [...new Set((groups ?? [])
    .filter(group => group.attributes & GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY)
    .map(group => group.sid.toUpperCase()))].sort();
}

function canonicalOrder(aces: readonly SrmAce[]): Array<{ ace: SrmAce; index: number }> {
  const rank = (ace: SrmAce) => (ace.inherited ? 2 : 0) + (ace.type === 'deny' ? 0 : 1);
  return aces.map((ace, index) => ({ ace, index }))
    .sort((a, b) => rank(a.ace) - rank(b.ace) || a.index - b.index);
}

export function srmAccessCheck(
  subject: SrmSubject,
  descriptor: SrmDescriptor,
  requestedMask: number,
  options: SrmOptions = {}
): SrmDecision {
  // Accumulate mode checks a specific mask: MAXIMUM_ALLOWED is an
  // ordinary bit there, not a request for the whole granted set.
  const maximumAllowed = options.evaluation !== 'accumulate'
    && (requestedMask & MAXIMUM_ALLOWED) !== 0;
  const requested = mapGenericMask(
    maximumAllowed ? requestedMask & ~MAXIMUM_ALLOWED : requestedMask,
    options.genericObjectType ?? 'file');
  const trace: SrmTraceEntry[] = [];
  const finish = (partial: Partial<SrmDecision> & { granted: boolean }): SrmDecision => {
    const grantedMask = (partial.grantedMask ?? (partial.granted ? requested : 0)) >>> 0;
    const remainingMask = (partial.remainingMask ?? (requested & ~grantedMask)) >>> 0;
    return {
      grantedMask, remainingMask, remaining: remainingMask,
      decidedAt: -1, mandatoryDenied: false, privilegesUsed: [],
      reason: partial.granted ? 'granted' : 'denied', trace, ...partial
    } as SrmDecision;
  };

  const enabled = new Set<string>([fold(subject.userSid)]);
  const denyOnly = new Set<string>();
  const all = new Set<string>([fold(subject.userSid)]);
  for (const group of subject.groups) {
    const sid = fold(group.sid);
    all.add(sid);
    if (group.attributes & GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY) denyOnly.add(sid);
    else if (isEnabledGroup(group)) enabled.add(sid);
    // Disabled groups are in `all` for auditing/owner-group purposes
    // only; they match neither allow nor deny ACEs.
  }
  for (const sid of denyOnly) enabled.delete(sid);

  // Mandatory Integrity Control, before the DACL and owner rights.
  let mandatoryBlocked = 0;
  if (!options.skipMandatoryCheck) {
    const objectRid = descriptor.integrityRid ?? MEDIUM_INTEGRITY_RID;
    const policy = descriptor.integrityPolicy ?? MandatoryPolicy.NoWriteUp;
    if (subject.integrityRid < objectRid) {
      if (policy & MandatoryPolicy.NoWriteUp)
        mandatoryBlocked |= requested & (options.writeClassMask ?? FILE_WRITE_CLASS);
      if (policy & MandatoryPolicy.NoReadUp)
        mandatoryBlocked |= requested & (options.readClassMask ?? FILE_READ_CLASS);
      if (policy & MandatoryPolicy.NoExecuteUp)
        mandatoryBlocked |= requested & (options.executeClassMask ?? FILE_EXECUTE_CLASS);
    }
  }

  const privilegeFallback = (grantedMask: number): SrmDecision | null => {
    let remaining = (requested & ~grantedMask) >>> 0;
    if (!remaining) return null;
    const used: string[] = [];
    for (const override of options.privilegeOverrides ?? []) {
      if (!(remaining & override.mask)) continue;
      const held = (subject.privileges ?? []).some(privilege =>
        privilege.name.toLowerCase() === override.name.toLowerCase()
        && (privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_ENABLED));
      if (!held) continue;
      remaining = (remaining & ~override.mask) >>> 0;
      used.push(override.name);
      if (!remaining) break;
    }
    if (remaining || !used.length) return null;
    return finish({ granted: true, grantedMask: requested,
      privilegesUsed: used, reason: 'privilege',
      mandatoryDenied: mandatoryBlocked !== 0 });
  };

  if (descriptor.dacl === null) {
    if (mandatoryBlocked && !maximumAllowed)
      return privilegeFallback(requested & ~mandatoryBlocked)
        ?? finish({ granted: false, grantedMask: requested & ~mandatoryBlocked,
          mandatoryDenied: true, reason: 'mandatory-integrity' });
    return finish({ granted: true, grantedMask: requested & ~mandatoryBlocked,
      mandatoryDenied: mandatoryBlocked !== 0, reason: 'null-dacl' });
  }

  const ordered = options.order === 'stored'
    ? descriptor.dacl.map((ace, index) => ({ ace, index }))
    : canonicalOrder(descriptor.dacl);
  const objectTypeGuids = new Set((options.objectTypeGuids ?? [])
    .map(guid => guid.trim().replace(/^\{|\}$/g, '').toLowerCase()));
  const aceMatches = (ace: SrmAce): boolean => {
    if (ace.inheritOnly) return false;
    if (ace.objectTypeGuid
      && !objectTypeGuids.has(ace.objectTypeGuid.trim().replace(/^\{|\}$/g, '').toLowerCase()))
      return false;
    const sid = fold(ace.sid);
    return ace.type === 'deny'
      ? enabled.has(sid) || denyOnly.has(sid)
      : enabled.has(sid);
  };

  if (maximumAllowed) {
    let granted = 0;
    let blocked = mandatoryBlocked;
    for (const { ace, index } of ordered) {
      const matched = aceMatches(ace);
      if (matched && ace.type === 'deny') blocked |= ace.mask & ~granted;
      if (matched && ace.type === 'allow') granted |= ace.mask & ~blocked;
      trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
        granted: granted >>> 0, outcome: matched ? ace.type : 'skip' });
    }
    // Owner implicit bits are part of the maximum allowed set too.
    const ownerImplicit = options.ownerImplicitMask ?? (READ_CONTROL | WRITE_DAC);
    if (descriptor.ownerSid && fold(descriptor.ownerSid) === fold(subject.userSid))
      granted |= ownerImplicit & ~blocked;
    if (options.ownerGroupImplicitMask && descriptor.ownerSid
      && enabled.has(fold(descriptor.ownerSid)))
      granted |= options.ownerGroupImplicitMask & ~blocked;
    // MAXIMUM_ALLOWED reports the whole granted set; specific bits
    // requested alongside it must be inside that set.
    const grantedMask = granted >>> 0;
    const ok = (grantedMask & requested) === requested;
    if (!ok) {
      const viaPrivilege = privilegeFallback(grantedMask & requested);
      if (viaPrivilege) return viaPrivilege;
    }
    return finish({ granted: ok, grantedMask,
      remainingMask: (requested & ~grantedMask) >>> 0,
      mandatoryDenied: mandatoryBlocked !== 0,
      reason: ok ? 'granted' : mandatoryBlocked ? 'mandatory-integrity' : 'denied' });
  }

  if (options.evaluation === 'accumulate') {
    // AD DS directory walk. Mandatory-blocked bits start out denied
    // (MIC still precedes owner rights); the directory adapter skips
    // MIC, so for directory objects this set starts empty. Owner
    // implicit bits are granted before the walk and no deny ACE can
    // take them back. The whole DACL is walked in the given order:
    // a deny records only bits not already granted, an allow grants
    // only bits not already denied.
    let denied = mandatoryBlocked;
    let granted = 0;
    const ownerImplicit = options.ownerImplicitMask ?? (READ_CONTROL | WRITE_DAC);
    if (descriptor.ownerSid && fold(descriptor.ownerSid) === fold(subject.userSid))
      granted |= requested & ownerImplicit;
    if (options.ownerGroupReadControl && descriptor.ownerSid
      && all.has(fold(descriptor.ownerSid)))
      granted |= requested & READ_CONTROL;
    if (options.ownerGroupImplicitMask && descriptor.ownerSid
      && enabled.has(fold(descriptor.ownerSid)))
      granted |= requested & options.ownerGroupImplicitMask;
    granted = (granted & ~denied) >>> 0;

    let decidedAt = -1;
    let deniedByAceIndex: number | undefined;
    for (const { ace, index } of ordered) {
      const remainingBefore = (requested & ~granted) >>> 0;
      let matched = false;
      let outcome: SrmTraceEntry['outcome'] = 'skip';
      if (aceMatches(ace)) {
        const relevant = requested & ace.mask;
        if (ace.type === 'deny') {
          const newlyDenied = relevant & ~granted & ~denied;
          if (newlyDenied) {
            denied = (denied | newlyDenied) >>> 0;
            matched = true;
            outcome = 'deny';
            if (deniedByAceIndex === undefined) deniedByAceIndex = index;
          } else outcome = 'no-intersect';
        } else {
          const newlyGranted = relevant & ~denied & ~granted;
          if (newlyGranted) {
            granted = (granted | newlyGranted) >>> 0;
            matched = true;
            outcome = (requested & ~granted) === 0 ? 'grant' : 'partial';
            if (outcome === 'grant' && decidedAt === -1) decidedAt = index;
          } else outcome = 'no-intersect';
        }
      }
      trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
        remainingBefore, remainingAfter: (requested & ~granted) >>> 0,
        granted: granted >>> 0, outcome });
    }

    let remaining = (requested & ~granted) >>> 0;
    if (remaining && deniedByAceIndex === undefined && !mandatoryBlocked) {
      const adminImplicit = options.administratorsImplicitMask ?? 0;
      if (adminImplicit && enabled.has(ADMINISTRATORS_SID)
        && (remaining & ~adminImplicit) === 0) {
        granted = requested;
        remaining = 0;
      }
    }
    if (decidedAt === -1 && deniedByAceIndex !== undefined) decidedAt = deniedByAceIndex;
    const grantedMask = (requested & granted) >>> 0;
    if (remaining) {
      const viaPrivilege = privilegeFallback(grantedMask);
      if (viaPrivilege) return { ...viaPrivilege, decidedAt, deniedByAceIndex, trace };
      return finish({ granted: false, grantedMask, remainingMask: remaining,
        decidedAt, deniedByAceIndex,
        mandatoryDenied: mandatoryBlocked !== 0,
        reason: mandatoryBlocked && (remaining & mandatoryBlocked) !== 0
          && deniedByAceIndex === undefined ? 'mandatory-integrity' : 'denied' });
    }
    return finish({ granted: true, grantedMask: requested, remainingMask: 0,
      decidedAt, deniedByAceIndex });
  }

  if (mandatoryBlocked) {
    return privilegeFallback(requested & ~mandatoryBlocked)
      ?? finish({ granted: false, grantedMask: 0,
        mandatoryDenied: true, reason: 'mandatory-integrity' });
  }

  let remaining = requested;
  const ownerImplicit = options.ownerImplicitMask ?? (READ_CONTROL | WRITE_DAC);
  if (descriptor.ownerSid && fold(descriptor.ownerSid) === fold(subject.userSid))
    remaining &= ~ownerImplicit;
  if (options.ownerGroupReadControl && descriptor.ownerSid
    && all.has(fold(descriptor.ownerSid)))
    remaining &= ~READ_CONTROL;
  if (options.ownerGroupImplicitMask && descriptor.ownerSid
    && enabled.has(fold(descriptor.ownerSid)))
    remaining = (remaining & ~options.ownerGroupImplicitMask) >>> 0;
  remaining >>>= 0;
  if (!remaining) return finish({ granted: true, grantedMask: requested });

  let decidedAt = -1;
  let deniedByAceIndex: number | undefined;
  for (const { ace, index } of ordered) {
    const matched = aceMatches(ace);
    const before = remaining;
    let outcome: SrmTraceEntry['outcome'] = 'skip';
    if (matched && ace.type === 'deny' && (ace.mask & remaining)) {
      outcome = 'deny';
      decidedAt = index;
      deniedByAceIndex = index;
      trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
        remainingBefore: before >>> 0, remainingAfter: remaining >>> 0, outcome });
      break;
    }
    if (matched && ace.type === 'allow') {
      remaining = (remaining & ~ace.mask) >>> 0;
      outcome = remaining === 0 ? 'grant' : 'partial';
    } else if (matched) outcome = 'no-intersect';
    trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
      remainingBefore: before >>> 0, remainingAfter: remaining >>> 0, outcome });
    if (remaining === 0) { decidedAt = index; break; }
  }

  if (remaining && deniedByAceIndex === undefined) {
    const adminImplicit = options.administratorsImplicitMask ?? 0;
    if (adminImplicit && enabled.has(ADMINISTRATORS_SID)
      && (remaining & ~adminImplicit) === 0)
      remaining = 0;
  }

  const grantedMask = (requested & ~remaining) >>> 0;
  if (remaining) {
    const viaPrivilege = privilegeFallback(grantedMask);
    if (viaPrivilege) return { ...viaPrivilege, decidedAt, deniedByAceIndex, trace };
    return finish({ granted: false, grantedMask, decidedAt, deniedByAceIndex });
  }
  return finish({ granted: true, grantedMask: requested, decidedAt });
}
