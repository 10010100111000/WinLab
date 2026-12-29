import type { MachineTrustReference, MachineTrustScope, MachineTrustVault } from '../../storage/MachineTrustVault';
import { computeAesCredential, deriveAesSessionKey, equalCredential, validClientChallenge } from './NetlogonCrypto';

// Host-private semantic core, NOT an RPC transport or Runtime API. The
// future trusted RPC dispatcher must supply peer identity and resolve
// enabled machine accounts from the selected DC's current Directory state.
// Pending disabled accounts are explicitly ineligible for negotiation.
// MS-NRPC NegotiateFlags: W (AES), Y (Secure RPC), and R (NetrServerPasswordSet2).
export const NETLOGON_NEG_SUPPORTS_AES = 0x01000000;
export const NETLOGON_NEG_SUPPORTS_SECURE_RPC = 0x40000000;
export const NETLOGON_NEG_SUPPORTS_PASSWORD_SET2 = 0x00020000;
export const WORKSTATION_SECURE_CHANNEL = 2;
type Failure = { ok: false; status: 'STATUS_ACCESS_DENIED' | 'STATUS_INVALID_PARAMETER' | 'STATUS_DOWNGRADE_DETECTED' | 'STATUS_NO_TRUST_SAM_ACCOUNT' };
type Result<T> = { ok: true; result: T } | Failure;
const deny = (status: Failure['status'] = 'STATUS_ACCESS_DENIED'): Failure => ({ ok: false, status });
const CHALLENGE_TTL_MS = 30_000;
const MAX_CHALLENGES = 256;

export interface NetlogonPeer extends MachineTrustScope {
  runtimeId: string;
  dcRuntimeId: string;
  computerName: string;
  associationId?: string;
}
export interface NetlogonAccount {
  scope: MachineTrustScope;
  runtimeId: string;
  dcRuntimeId: string;
  computerObjectId: string;
  objectSid?:string;
  computerName: string;
  accountName: string;
  accountRid: number;
  netbiosDomainName?: string;
  dnsDomainName?: string;
  dnsHostName?: string;
  enabled: boolean;
  memberReference: MachineTrustReference;
  reference: MachineTrustReference;
}
type AccountResolver = (peer: NetlogonPeer) => Promise<NetlogonAccount | null>;
type PasswordReader = Pick<MachineTrustVault, 'withPassword'>;
interface Challenge {
  fingerprint: string;
  client: Uint8Array;
  server: Uint8Array;
  expiresAt: number;
}
export interface Authenticate3Request {
  computerName: string;
  accountName: string;
  secureChannelType: number;
  clientCredential: Uint8Array;
  negotiateFlags: number;
}
export interface Authenticate3Response {
  serverCredential: Uint8Array;
  negotiateFlags: number;
  accountRid: number;
}
function peerKey(peer: NetlogonPeer): string {
  return JSON.stringify([peer.labId, peer.domainId, peer.domainControllerId, peer.machineId, peer.runtimeId, peer.dcRuntimeId, peer.computerName, peer.associationId ?? null]);
}
function scopeMatches(a: MachineTrustScope, b: MachineTrustScope): boolean {
  return a.labId === b.labId && a.domainId === b.domainId &&
    a.domainControllerId === b.domainControllerId && a.machineId === b.machineId;
}
function validRid(rid: number): boolean {
  return Number.isInteger(rid) && rid > 0 && rid <= 0xffffffff;
}
function validAccount(peer: NetlogonPeer, account: NetlogonAccount | null): account is NetlogonAccount {
  return !!account && account.enabled && scopeMatches(peer, account.scope) &&
    account.runtimeId === peer.runtimeId && account.dcRuntimeId === peer.dcRuntimeId &&
    !!account.computerObjectId && validRid(account.accountRid) &&
    /^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(account.computerName) &&
    account.accountName.toLowerCase() === account.computerName.toLowerCase() + '$' &&
    account.memberReference.endpoint === 'member' && account.memberReference.format === 'utf16le-machine-password' &&
    account.reference.endpoint === 'dc' && account.reference.format === account.memberReference.format &&
    account.memberReference.pairId === account.reference.pairId &&
    account.memberReference.generation === account.reference.generation &&
    account.memberReference.id !== account.reference.id;
}
function fingerprint(account: NetlogonAccount): string {
  const member = account.memberReference, dc = account.reference;
  return JSON.stringify([account.computerObjectId, account.computerName.toLowerCase(), account.accountName.toLowerCase(),
    account.accountRid, member.id, member.pairId, member.generation, member.endpoint, member.format,
    dc.id, dc.pairId, dc.generation, dc.endpoint, dc.format]);
}
function offeredAes(flags: number): boolean {
  return Number.isInteger(flags) && flags >= 0 && flags <= 0xffffffff && (flags & NETLOGON_NEG_SUPPORTS_AES) !== 0;
}
function clearChallenge(entry: Challenge) { entry.client.fill(0); entry.server.fill(0); }

// A negotiated key and seed are in memory, not serializable properties.
// This material alone is not an established sign/seal context or domain join.
export class NetlogonSessionMaterial {
  #sessionKey: Uint8Array;
  #storedCredential: Uint8Array;
  #disposed = false;
  constructor(key: Uint8Array, seed: Uint8Array) {
    if (key.length !== 16 || seed.length !== 8) throw new Error('Invalid Netlogon session material.');
    this.#sessionKey = key.slice(); this.#storedCredential = seed.slice();
  }
  async withMaterial<T>(consume: (key: Uint8Array, seed: Uint8Array) => T | Promise<T>): Promise<T> {
    if (this.#disposed) throw new Error('Netlogon material is disposed.');
    const key = this.#sessionKey.slice(), seed = this.#storedCredential.slice();
    try { return await consume(key, seed); }
    finally { key.fill(0); seed.fill(0); }
  }
  dispose(): void {
    this.#disposed = true;
    this.#sessionKey.fill(0); this.#storedCredential.fill(0);
  }
}

export class NetlogonChallengeServer {
  private readonly pending = new Map<string, Challenge>();
  constructor(private readonly vault: PasswordReader, private readonly resolveAccount: AccountResolver,
    private readonly now: () => number = () => Date.now(), private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly supportedFlags: number = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC) {}

  private purge(): void {
    for (const [key, entry] of this.pending) {
      if (entry.expiresAt <= this.now()) { clearChallenge(entry); this.pending.delete(key); }
    }
  }
  discard(peer: NetlogonPeer): void {
    const key = peerKey(peer), entry = this.pending.get(key);
    if (entry) { clearChallenge(entry); this.pending.delete(key); }
  }
  discardAssociation(associationId: string): void {
    for (const [key, entry] of this.pending) {
      const parts = JSON.parse(key) as unknown[];
      if (parts[6] === associationId) { clearChallenge(entry); this.pending.delete(key); }
    }
  }
  // NetrServerReqChallenge semantic subset; transport binding is external.
  async netrServerReqChallenge(peer: NetlogonPeer, computerName: string, clientChallenge: Uint8Array): Promise<Result<Uint8Array>> {
    if (!validClientChallenge(clientChallenge)) return deny('STATUS_INVALID_PARAMETER');
    const client = clientChallenge.slice();
    try {
      const account = await this.resolveAccount(peer);
      if (!validAccount(peer, account) || account.computerName.toLowerCase() !== computerName.toLowerCase()) {
        return deny('STATUS_NO_TRUST_SAM_ACCOUNT');
      }
      this.purge();
      const key = peerKey(peer);
      if (this.pending.has(key) || this.pending.size >= MAX_CHALLENGES) return deny();
      const server = this.cryptoProvider.getRandomValues(new Uint8Array(8));
      this.pending.set(key, { fingerprint: fingerprint(account), client: client.slice(), server: server.slice(),
        expiresAt: this.now() + CHALLENGE_TTL_MS });
      return { ok: true, result: server };
    } catch { return deny(); }
    finally { client.fill(0); }
  }
  // One-time challenge consumption happens before any asynchronous work.
  // The returned material belongs to the Host dispatcher, NEVER the wire.
  async netrServerAuthenticate3(peer: NetlogonPeer, request: Authenticate3Request):
    Promise<Result<{ response: Authenticate3Response; material: NetlogonSessionMaterial; requestedFlags: number }>> {
    this.purge();
    const key = peerKey(peer), entry = this.pending.get(key);
    if (!entry) return deny();
    this.pending.delete(key);
    const received = request.clientCredential.slice();
    let sessionKey: Uint8Array | undefined;
    let expected: Uint8Array | undefined;
    try {
      if (!offeredAes(request.negotiateFlags)) return deny('STATUS_DOWNGRADE_DETECTED');
      if (request.secureChannelType !== WORKSTATION_SECURE_CHANNEL || received.length !== 8) return deny('STATUS_INVALID_PARAMETER');
      const account = await this.resolveAccount(peer);
      if (!validAccount(peer, account) || fingerprint(account) !== entry.fingerprint ||
        request.computerName.toLowerCase() !== account.computerName.toLowerCase() ||
        request.accountName.toLowerCase() !== account.accountName.toLowerCase()) return deny('STATUS_NO_TRUST_SAM_ACCOUNT');
      const derived = await this.vault.withPassword(account.scope, 'dc', account.reference,
        password => deriveAesSessionKey(password, entry.client, entry.server, this.cryptoProvider));
      if (!derived) return deny();
      sessionKey = derived;
      expected = await computeAesCredential(sessionKey, entry.client, this.cryptoProvider);
      if (!equalCredential(expected, received)) return deny();
      const response = await computeAesCredential(sessionKey, entry.server, this.cryptoProvider);
      const fresh = await this.resolveAccount(peer);
      if (entry.expiresAt <= this.now() || !validAccount(peer, fresh) || fingerprint(fresh) !== entry.fingerprint) {
        response.fill(0); return deny();
      }
      const negotiatedFlags=request.negotiateFlags&this.supportedFlags;
      if((negotiatedFlags&NETLOGON_NEG_SUPPORTS_AES)===0){response.fill(0);return deny('STATUS_DOWNGRADE_DETECTED');}
      return { ok: true, result: {
        response: { serverCredential: response, negotiateFlags: negotiatedFlags, accountRid: fresh.accountRid },
        material: new NetlogonSessionMaterial(sessionKey, expected), requestedFlags: request.negotiateFlags
      } };
    } catch { return deny(); }
    finally { received.fill(0); sessionKey?.fill(0); expected?.fill(0); clearChallenge(entry); }
  }
}

// Member-side negotiation owns independent key material and verifies the
// server response exactly once. No fallback to legacy algorithms or
// assumption that a returned success status establishes mutual identity.
export class NetlogonClientAttempt {
  #key: Uint8Array;
  #seed: Uint8Array;
  #expected: Uint8Array;
  #finished = false;
  constructor(key: Uint8Array, seed: Uint8Array, expected: Uint8Array, private readonly rid: number,
    private readonly expiresAt: number, private readonly now: () => number, private readonly expectedFlags: number) {
    this.#key = key.slice(); this.#seed = seed.slice(); this.#expected = expected.slice();
  }
  finish(response: Authenticate3Response): Result<NetlogonSessionMaterial> {
    if (this.#finished) return deny();
    try {
      if (response.negotiateFlags !== this.expectedFlags) return deny('STATUS_DOWNGRADE_DETECTED');
      if (response.accountRid !== this.rid || this.expiresAt <= this.now() ||
        !equalCredential(response.serverCredential, this.#expected)) return deny();
      return { ok: true, result: new NetlogonSessionMaterial(this.#key, this.#seed) };
    } finally { this.dispose(); }
  }
  dispose(): void {
    this.#finished = true; this.#key.fill(0); this.#seed.fill(0); this.#expected.fill(0);
  }
}
export async function prepareNetlogonAuthenticate3(vault: PasswordReader, scope: MachineTrustScope, reference: MachineTrustReference,
  computerName: string, accountRid: number, client: Uint8Array, server: Uint8Array,
  now: () => number = () => Date.now(), cryptoProvider: Crypto = globalThis.crypto,
  requestedFlags: number = NETLOGON_NEG_SUPPORTS_AES):
  Promise<Result<{ request: Authenticate3Request; attempt: NetlogonClientAttempt }>> {
  if (!validClientChallenge(client) || server.length !== 8 || !validRid(accountRid) ||
    !Number.isInteger(requestedFlags) || requestedFlags < 0 || requestedFlags > 0xffffffff ||
    (requestedFlags & NETLOGON_NEG_SUPPORTS_AES) === 0 ||
    !/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(computerName) || reference.endpoint !== 'member') {
    return deny('STATUS_INVALID_PARAMETER');
  }
  const cc = client.slice(), sc = server.slice();
  const expiresAt = now() + CHALLENGE_TTL_MS;
  let sessionKey: Uint8Array | undefined, seed: Uint8Array | undefined, expected: Uint8Array | undefined;
  try {
    const derived = await vault.withPassword(scope, 'member', reference, password => deriveAesSessionKey(password, cc, sc, cryptoProvider));
    if (!derived) return deny();
    sessionKey = derived;
    seed = await computeAesCredential(sessionKey, cc, cryptoProvider);
    expected = await computeAesCredential(sessionKey, sc, cryptoProvider);
    if (expiresAt <= now()) return deny();
    return { ok: true, result: {
      request: { computerName, accountName: computerName + '$', secureChannelType: WORKSTATION_SECURE_CHANNEL,
        clientCredential: seed.slice(), negotiateFlags: requestedFlags },
      attempt: new NetlogonClientAttempt(sessionKey, seed, expected, accountRid, expiresAt, now,
        NETLOGON_NEG_SUPPORTS_AES | (requestedFlags & (NETLOGON_NEG_SUPPORTS_SECURE_RPC | NETLOGON_NEG_SUPPORTS_PASSWORD_SET2)))
    } };
  } catch { return deny(); }
  finally { cc.fill(0); sc.fill(0); sessionKey?.fill(0); seed?.fill(0); expected?.fill(0); }
}
