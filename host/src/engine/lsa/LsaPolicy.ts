/**
 * M3 LSA contracts. These rules do not duplicate UserRights: interactive
 * logon rights remain with InteractiveLogonPolicy until the SRM milestone.
 * A cached DOMAIN verifier is not an NT hash, NTLM credential or SAM record.
 */
export const LSA_CACHE_ITERATIONS = 120_000;
export const LSA_CACHE_LIMIT = 50;

export interface CachedDomainLogonRecord {
  domainDnsName: string;
  principalName: string;
  principalSid: string;
  tokenSids: string[];
  loginNames: string[];
  salt: string;
  verifier: string;
  iterations: number;
  cachedAt: number;
  lastUsed: number;
}

export type VerifiedCachedPrincipal = Pick<CachedDomainLogonRecord,
  'domainDnsName' | 'principalName' | 'principalSid' | 'tokenSids' | 'loginNames'>;

const sidPattern = /^S-\d-(?:\d+-)+\d+$/i;
const base64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function cachedLogonLimit(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(LSA_CACHE_LIMIT, Math.trunc(value)));
}

export function validLsaSecretName(name: string): string {
  if (typeof name !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(name))
    throw new TypeError('Invalid LSA secret name.');
  return name;
}

/** Reject corrupt, untrusted or stale-format cached records rather than
 * silently manufacturing a logon identity from incomplete persisted data. */
export function validateCachedLogon(record: unknown): CachedDomainLogonRecord {
  if (!record || typeof record !== 'object') throw new TypeError('Invalid cached domain logon.');
  const raw = record as Record<string, unknown>;
  const text = (key: string, max: number): string => {
    const value = raw[key];
    if (typeof value !== 'string' || !value || value.length > max || value.includes('\0'))
      throw new TypeError('Invalid cached logon ' + key);
    return value;
  };
  const principalSid = text('principalSid', 184);
  if (!sidPattern.test(principalSid)) throw new TypeError('Invalid cached domain account SID.');
  const domainDnsName = text('domainDnsName', 255).toLowerCase();
  const principalName = text('principalName', 256).toLowerCase();
  const tokenSids = raw.tokenSids;
  if (!Array.isArray(tokenSids) || tokenSids.length > 256 ||
      tokenSids.some(x => typeof x !== 'string' || !sidPattern.test(x)))
    throw new TypeError('Invalid cached token group SIDs.');
  const loginNames = raw.loginNames;
  if (!Array.isArray(loginNames) || loginNames.length > 32 ||
      loginNames.some(x => typeof x !== 'string' || !x || x.length > 256 || x.includes('\0')))
    throw new TypeError('Invalid cached logon aliases.');
  const salt = text('salt', 64), verifier = text('verifier', 128);
  if (!base64.test(salt) || !base64.test(verifier) ||
      Uint8Array.from(atob(salt), c => c.charCodeAt(0)).length !== 16 ||
      Uint8Array.from(atob(verifier), c => c.charCodeAt(0)).length !== 32)
    throw new TypeError('Invalid cached verifier length.');
  if (raw.iterations !== LSA_CACHE_ITERATIONS) throw new TypeError('Unsupported cache verifier format.');
  const cachedAt = raw.cachedAt, lastUsed = raw.lastUsed;
  if (typeof cachedAt !== 'number' || !Number.isSafeInteger(cachedAt) || cachedAt < 0 ||
      typeof lastUsed !== 'number' || !Number.isSafeInteger(lastUsed) || lastUsed < 0)
    throw new TypeError('Invalid cached logon timestamps.');
  return {
    domainDnsName, principalName, principalSid,
    tokenSids: [...new Set([principalSid, ...tokenSids.map(x => x.toUpperCase())])],
    loginNames: [...new Set(loginNames.map(x => x.toLowerCase()))],
    salt, verifier, iterations: LSA_CACHE_ITERATIONS, cachedAt, lastUsed
  };
}

export function matchesCachedIdentity(record: CachedDomainLogonRecord, username: string,
  domainDnsName: string): boolean {
  const domain = domainDnsName.toLowerCase();
  if (record.domainDnsName !== domain) return false;
  const name = username.trim().toLowerCase();
  const variants = new Set([name]);
  if (name.endsWith('@' + domain)) variants.add(name.slice(0, -domain.length - 1));
  if (name.includes('\\')) variants.add(name.slice(name.lastIndexOf('\\') + 1));
  return [...variants].some(v => v === record.principalName || record.loginNames.includes(v));
}
