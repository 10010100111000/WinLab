/**
 * LSA contracts. The SECURITY container is the single authority for the
 * local account (password/lockout) policy and the User Rights Assignment
 * overrides; TokenPolicy/InteractiveLogonPolicy only evaluate them, and
 * the guest holds a read-only projection. A cached DOMAIN verifier is not
 * an NT hash, NTLM credential or SAM record.
 */

/** Local account policy as the Security Policy editor edits it. Field
 * names match the guest projection; `cachedLogonsCount` is stored as its
 * own SECURITY value (see LsaHive) and merged into the projection. */
export interface LsaAccountPolicy {
  minLength: number;
  complexity: boolean;
  maxAgeDays: number;
  minAgeDays: number;
  history: number;
  lockoutThreshold: number;
  lockoutMinutes: number;
  lockoutWindowMinutes: number;
  reversible: boolean;
}

export type LsaAccountPolicyProjection = LsaAccountPolicy & { cachedLogonsCount: number };

export const DEFAULT_LSA_ACCOUNT_POLICY: LsaAccountPolicy = {
  minLength: 0, complexity: true, maxAgeDays: 42, minAgeDays: 0, history: 0,
  lockoutThreshold: 0, lockoutMinutes: 10, lockoutWindowMinutes: 10, reversible: false
};

const ACCOUNT_POLICY_LIMITS: Record<string, [number, number]> = {
  minLength: [0, 128], maxAgeDays: [0, 999], minAgeDays: [0, 998], history: [0, 24],
  lockoutThreshold: [0, 999], lockoutMinutes: [0, 99999], lockoutWindowMinutes: [0, 99999]
};
const ACCOUNT_POLICY_BOOLEANS = ['complexity', 'reversible'] as const;

/** Normalize a policy write: unknown fields are rejected, numbers are
 * truncated and clamped to the editor's ranges (as the guest adapter did),
 * booleans must be booleans. Returns only the fields present in `input`. */
export function normalizeAccountPolicyUpdate(input: unknown): Partial<LsaAccountPolicy> {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new TypeError('Invalid LSA account policy.');
  const raw = input as Record<string, unknown>;
  const out: Record<string, number | boolean> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (key in ACCOUNT_POLICY_LIMITS) {
      if (typeof value !== 'number' || !Number.isFinite(value))
        throw new TypeError('Invalid LSA account policy ' + key);
      const [min, max] = ACCOUNT_POLICY_LIMITS[key];
      out[key] = Math.max(min, Math.min(max, Math.trunc(value)));
    } else if ((ACCOUNT_POLICY_BOOLEANS as readonly string[]).includes(key)) {
      if (typeof value !== 'boolean') throw new TypeError('Invalid LSA account policy ' + key);
      out[key] = value;
    } else {
      throw new TypeError('Unknown LSA account policy field ' + key);
    }
  }
  return out as Partial<LsaAccountPolicy>;
}

/** Validate a stored policy record strictly: a corrupt SECURITY value must
 * fail loudly instead of silently manufacturing a weaker policy. */
export function validateStoredAccountPolicy(value: unknown): LsaAccountPolicy {
  const update = normalizeAccountPolicyUpdate(value);
  const raw = value as Record<string, unknown>;
  for (const key of [...Object.keys(ACCOUNT_POLICY_LIMITS), ...ACCOUNT_POLICY_BOOLEANS]) {
    if (!(key in raw)) throw new TypeError('Corrupt LSA account policy: missing ' + key);
    if (update[key as keyof LsaAccountPolicy] !== raw[key])
      throw new TypeError('Corrupt LSA account policy: out of range ' + key);
  }
  return { ...DEFAULT_LSA_ACCOUNT_POLICY, ...update };
}

/** User Rights Assignment overrides only; absent rights use the TokenPolicy
 * defaults at evaluation time. Entries are SIDs (optionally `*`-prefixed,
 * as GptTmpl.inf writes them) or well-known account names. */
export type LsaUserRights = Record<string, string[]>;

const RIGHT_NAME = /^Se[A-Za-z]+(?:Privilege|Right)$/;

export function validateUserRights(value: unknown): LsaUserRights {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new TypeError('Invalid LSA user rights assignment.');
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > 128) throw new TypeError('Too many LSA user rights.');
  const out: LsaUserRights = {};
  for (const [name, list] of entries) {
    if (!RIGHT_NAME.test(name)) throw new TypeError('Invalid LSA user right name ' + name);
    if (!Array.isArray(list) || list.length > 256 ||
        list.some(item => typeof item !== 'string' || !item.trim() || item.length > 256 || item.includes('\0')))
      throw new TypeError('Invalid LSA user right entries for ' + name);
    out[name] = [...new Set(list.map(item => item.trim()))];
  }
  return out;
}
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
