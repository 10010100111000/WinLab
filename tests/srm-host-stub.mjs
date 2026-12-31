/* Test double for the host SRM/token boundary (WS.sec) used by the
 * standalone js/model tests. The semantic authority is the host
 * SecurityReferenceMonitor and its vitest suite; this stub only
 * implements the same contract over the plain token projections the
 * node harnesses construct, the way registry-test.mjs stubs the
 * registry engine. */
const IL_RID = { Untrusted: 0, Low: 4096, Medium: 8192, High: 12288, System: 16384 };
const GENERIC = {
  file: { read: 0x120089, write: 0x120116, execute: 0x1200a0, all: 0x1f01ff },
  registry: { read: 0x20019, write: 0x20006, execute: 0x20019, all: 0xf003f },
  service: { read: 0x2008d, write: 0x20002, execute: 0x20170, all: 0xf01ff }
};
const fold = sid => String(sid).toUpperCase();

function evaluate(subject, descriptor, requestedMask, options = {}) {
  const maximum = (requestedMask & 0x02000000) !== 0;
  const map = GENERIC[options.genericObjectType || 'file'];
  let requested = (requestedMask & ~0x02000000) & 0x0fffffff;
  if (requestedMask & 0x80000000) requested |= map.read;
  if (requestedMask & 0x40000000) requested |= map.write;
  if (requestedMask & 0x20000000) requested |= map.execute;
  if (requestedMask & 0x10000000) requested |= map.all;
  requested >>>= 0;
  const enabled = new Set([fold(subject.userSid), ...(subject.enabledSids || []).map(fold)]);
  const denyOnly = new Set((subject.denyOnlySids || []).map(fold));
  for (const sid of denyOnly) enabled.delete(sid);
  const all = new Set([...enabled, ...denyOnly, ...(subject.disabledSids || []).map(fold)]);
  let mandatoryBlocked = 0;
  if (!options.skipMandatoryCheck
    && (subject.integrityRid ?? 8192) < (descriptor.integrityRid ?? 8192)) {
    const policy = descriptor.integrityPolicy ?? 1;
    if (policy & 1) mandatoryBlocked |= requested & (options.writeClassMask ?? 0x2 | 0x4 | 0x10 | 0x100 | 0x10000 | 0x40000 | 0x80000);
    if (policy & 2) mandatoryBlocked |= requested & (options.readClassMask ?? 0x1 | 0x8 | 0x80);
    if (policy & 4) mandatoryBlocked |= requested & (options.executeClassMask ?? 0x20);
  }
  const trace = [];
  const finish = (granted, grantedMask, extra = {}) => ({
    granted, grantedMask: grantedMask >>> 0,
    remaining: (requested & ~grantedMask) >>> 0,
    remainingMask: (requested & ~grantedMask) >>> 0,
    decidedAt: -1, mandatoryDenied: mandatoryBlocked !== 0,
    privilegesUsed: [], reason: granted ? 'granted' : 'denied', trace, ...extra
  });
  const fallback = grantedMask => {
    let remaining = (requested & ~grantedMask) >>> 0;
    const used = [];
    for (const override of options.privilegeOverrides || []) {
      const held = (subject.privileges || []).some(p =>
        p.name === override.name && p.enabled);
      if (!held || !(remaining & override.mask)) continue;
      remaining = (remaining & ~override.mask) >>> 0;
      used.push(override.name);
    }
    return !remaining && used.length
      ? finish(true, requested, { privilegesUsed: used, reason: 'privilege' }) : null;
  };
  if (descriptor.dacl === null) return finish(true, requested & ~mandatoryBlocked);
  const rank = ace => (ace.inherited ? 2 : 0) + (ace.type === 'deny' ? 0 : 1);
  const ordered = (descriptor.dacl || []).map((ace, index) => ({ ace, index }));
  if (options.order !== 'stored') ordered.sort((a, b) => rank(a.ace) - rank(b.ace) || a.index - b.index);
  const matches = ace => !ace.inheritOnly && (ace.type === 'deny'
    ? enabled.has(fold(ace.sid)) || denyOnly.has(fold(ace.sid))
    : enabled.has(fold(ace.sid)));
  if (maximum) {
    let granted = 0, blocked = mandatoryBlocked;
    for (const { ace, index } of ordered) {
      const matched = matches(ace);
      if (matched && ace.type === 'deny') blocked |= ace.mask & ~granted;
      if (matched && ace.type === 'allow') granted |= ace.mask & ~blocked;
      trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
        granted: granted >>> 0, outcome: matched ? ace.type : 'skip' });
    }
    const ok = (granted & requested) === requested;
    return finish(ok, granted, { remaining: (requested & ~granted) >>> 0 });
  }
  if (mandatoryBlocked) return fallback(requested & ~mandatoryBlocked) || finish(false, 0);
  let remaining = requested;
  if (descriptor.ownerSid && fold(descriptor.ownerSid) === fold(subject.userSid))
    remaining &= ~(options.ownerImplicitMask ?? 0x60000);
  if (options.ownerGroupReadControl && descriptor.ownerSid && all.has(fold(descriptor.ownerSid)))
    remaining &= ~0x20000;
  remaining >>>= 0;
  let decidedAt = -1, deniedByAceIndex;
  for (const { ace, index } of ordered) {
    if (!remaining) break;
    const matched = matches(ace);
    const before = remaining;
    let outcome = 'skip';
    if (matched && ace.type === 'deny' && (ace.mask & remaining)) {
      outcome = 'deny'; decidedAt = index; deniedByAceIndex = index;
      trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
        remainingBefore: before, remainingAfter: remaining, outcome });
      break;
    }
    if (matched && ace.type === 'allow') {
      remaining = (remaining & ~ace.mask) >>> 0;
      outcome = remaining === 0 ? 'grant' : 'partial';
    } else if (matched) outcome = 'no-intersect';
    trace.push({ index, type: ace.type, sid: ace.sid, mask: ace.mask, matched,
      remainingBefore: before, remainingAfter: remaining, outcome });
    if (remaining === 0) decidedAt = index;
  }
  if (remaining && deniedByAceIndex === undefined && options.administratorsImplicitMask
    && enabled.has('S-1-5-32-544') && (remaining & ~options.administratorsImplicitMask) === 0)
    remaining = 0;
  const grantedMask = (requested & ~remaining) >>> 0;
  if (remaining) return fallback(grantedMask) || finish(false, grantedMask, { decidedAt, deniedByAceIndex });
  return finish(true, requested, { decidedAt });
}

export function makeSecStub() {
  const accessToken = identity => {
    const token = identity?.uac?.currentToken;
    if (!token) return null;
    return {
      principalSid: token.principalSid || identity.principalSid,
      integrityLevel: token.integrityLevel || 'Medium',
      integrityRid: token.integrityRid ?? IL_RID[token.integrityLevel || 'Medium'],
      denyOnlySids: token.denyOnlySids || [],
      privileges: token.privileges || [],
      isElevated: !!token.isElevated,
      ...token
    };
  };
  const subjectOfToken = token => ({
    userSid: token.principalSid,
    enabledSids: (token.tokenSids || []).filter(sid =>
      !(token.denyOnlySids || []).some(d => fold(d) === fold(sid))),
    denyOnlySids: token.denyOnlySids || [],
    integrityRid: token.integrityRid ?? IL_RID[token.integrityLevel || 'Medium'],
    privileges: token.privileges || []
  });
  return {
    accessToken,
    srmAccessCheck(identity, descriptor, mask, options) {
      const token = accessToken(identity);
      if (!token) return { granted: false, grantedMask: 0, remaining: mask >>> 0,
        remainingMask: mask >>> 0, decidedAt: -1, mandatoryDenied: false,
        privilegesUsed: [], reason: 'denied', trace: [], code: 'InvalidToken' };
      return evaluate(subjectOfToken(token), descriptor, mask, options);
    },
    srmAccessCheckToken(token, descriptor, mask, options) {
      if (!token) return { granted: false, privilegesUsed: [], trace: [] };
      return evaluate(subjectOfToken(accessToken({ uac: { currentToken: token } })),
        descriptor, mask, options);
    },
    srmAccessCheckSubject: (subject, descriptor, mask, options) =>
      evaluate(subject, descriptor, mask, options),
    srmGenericMappings: () => GENERIC,
    srmMapGenericMask(mask, objectType) {
      const map = GENERIC[objectType || 'file'];
      let out = mask & 0x0fffffff;
      if (mask & 0x80000000) out |= map.read;
      if (mask & 0x40000000) out |= map.write;
      if (mask & 0x20000000) out |= map.execute;
      if (mask & 0x10000000) out |= map.all;
      return out >>> 0;
    },
    privilegeState(identity, name) {
      const token = accessToken(identity);
      const privilege = token?.privileges.find(p => p.name === name);
      return { held: !!privilege, enabled: !!privilege?.enabled,
        usedForAccess: !!privilege?.usedForAccess };
    },
    usePrivilege(identity, name, options = {}) {
      const token = identity?.uac?.currentToken;
      const privilege = token?.privileges?.find(p => p.name === name);
      if (!privilege) return false;
      if (!privilege.enabled) {
        if (!options.enable) return false;
        privilege.enabled = true;
      }
      privilege.usedForAccess = true;
      return true;
    }
  };
}
