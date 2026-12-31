import { LSA_CACHE_ITERATIONS, cachedLogonLimit, matchesCachedIdentity,
  type CachedDomainLogonRecord, type VerifiedCachedPrincipal } from './LsaPolicy';
import type { LsaProvider } from './LsaProvider';

/** Domain-authenticated identity supplied by the existing directory logon
 * path. M3 does not accept a PBKDF2 verifier as authentication proof. */
export interface DomainLogonForCache {
  accountAuthority: 'domain';
  domain: string;
  principalName: string;
  principalSid: string;
  loginName?: string;
  tokenSids: string[];
}

const binary = (bytes: Uint8Array): string => {
  let text = '';
  for (const value of bytes) text += String.fromCharCode(value);
  return btoa(text);
};
const unbinary = (value: string): Uint8Array => Uint8Array.from(atob(value), x => x.charCodeAt(0));
const rawBuffer = (value: Uint8Array): ArrayBuffer => Uint8Array.from(value).buffer;

/** The only cached-domain-password verifier, separate from SAM NT hashes.
 * PBKDF2 is an offline password check, never usable as NTLM key material. */
export class LsaAuthenticationEngine {
  constructor(private readonly lsa: LsaProvider,
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly now: () => number = Date.now) {}

  private async verifier(password: string, salt: Uint8Array): Promise<Uint8Array> {
    const bytes = new TextEncoder().encode(password);
    try {
      const key = await this.cryptoProvider.subtle.importKey('raw',rawBuffer(bytes),'PBKDF2',false,['deriveBits']);
      return new Uint8Array(await this.cryptoProvider.subtle.deriveBits({
        name:'PBKDF2',hash:'SHA-256',salt:rawBuffer(salt),iterations:LSA_CACHE_ITERATIONS
      },key,256));
    } finally { bytes.fill(0); }
  }

  async cacheSuccessfulDomainLogon(identity: DomainLogonForCache, password: string,
    maximum: number): Promise<boolean> {
    const limit = cachedLogonLimit(maximum);
    if (limit === 0) { this.lsa.trimCachedDomainLogons(0); return false; }
    if (!identity || identity.accountAuthority !== 'domain' ||
        typeof identity.domain !== 'string' || !identity.domain ||
        typeof identity.principalName !== 'string' || !identity.principalName ||
        typeof identity.principalSid !== 'string' ||
        !/^S-\d-(?:\d+-)+\d+$/i.test(identity.principalSid) ||
        !Array.isArray(identity.tokenSids) ||
        typeof password !== 'string' || !password || password.length > 1024)
      throw new TypeError('A verified domain logon identity and password are required.');
    const salt = this.cryptoProvider.getRandomValues(new Uint8Array(16));
    const hashed = await this.verifier(password,salt);
    try {
      const when = this.now();
      const account = identity.principalName;
      const shortName = account.includes('\\') ? account.slice(account.lastIndexOf('\\')+1)
        : account.includes('@') ? account.slice(0,account.indexOf('@')) : account;
      const names = [identity.loginName,account,shortName].filter(
        (value): value is string => typeof value === 'string' && !!value);
      const record: CachedDomainLogonRecord = {
        domainDnsName:identity.domain.toLowerCase(),principalName:identity.principalName.toLowerCase(),
        principalSid:identity.principalSid,
        tokenSids:[...new Set(identity.tokenSids)],
        loginNames:[...new Set(names.map(x => x.toLowerCase()))],
        salt:binary(salt),verifier:binary(hashed),iterations:LSA_CACHE_ITERATIONS,
        cachedAt:when,lastUsed:when
      };
      this.lsa.putCachedDomainLogon(record,limit);
      return true;
    } finally { salt.fill(0);hashed.fill(0); }
  }

  async verifyCachedDomainLogon(domainDnsName: string, username: string,
    password: string): Promise<VerifiedCachedPrincipal | null> {
    if (!domainDnsName || !username || !password || password.length > 1024) return null;
    // SECURITY is the only cache authority; deliberately no legacy extension fallback.
    const record = this.lsa.cachedDomainLogons().find(item =>
      matchesCachedIdentity(item,username,domainDnsName));
    if (!record) return null;
    const salt = unbinary(record.salt), expected = unbinary(record.verifier);
    let actual: Uint8Array | undefined;
    try {
      actual = await this.verifier(password,salt);
      let difference = actual.length ^ expected.length;
      for (let i=0;i<Math.min(actual.length,expected.length);i++) difference |= actual[i] ^ expected[i];
      if (difference !== 0) return null;
      this.lsa.touchCachedDomainLogon(record,this.now());
      return { domainDnsName:record.domainDnsName,principalName:record.principalName,
        principalSid:record.principalSid,loginNames:[...record.loginNames],tokenSids:[...record.tokenSids] };
    } finally { salt.fill(0);expected.fill(0);actual?.fill(0); }
  }
}
