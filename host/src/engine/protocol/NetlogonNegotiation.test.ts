import { describe, expect, it } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { IndexedDbMachineTrustStorage, MachineTrustVault } from '../../storage/MachineTrustVault';
import { randomClientChallenge } from './NetlogonCrypto';
import { NetlogonChallengeServer, NETLOGON_NEG_SUPPORTS_AES, prepareNetlogonAuthenticate3,
  type NetlogonAccount, type NetlogonPeer } from './NetlogonNegotiation';

async function fixture() {
  const scope = { labId: 'lab-test', domainId: 'domain-test', domainControllerId: 'dc-test', machineId: 'member-test' };
  const peer: NetlogonPeer = { ...scope, runtimeId: 'member-runtime', dcRuntimeId: 'dc-runtime', computerName: 'MEMBER01' };
  const vault = new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
  const pair = await vault.createPair(scope);
  let now = 100_000;
  const clock = () => now;
  const account: NetlogonAccount = {
    scope, runtimeId: peer.runtimeId, dcRuntimeId: peer.dcRuntimeId, computerObjectId: 'account-test',
    computerName: 'MEMBER01', accountName: 'MEMBER01$', accountRid: 1100, enabled: true,
    memberReference:pair.member,reference: pair.dc
  };
  const server = new NetlogonChallengeServer(vault, async () => structuredClone(account), clock);
  async function start() {
    const cc = randomClientChallenge();
    const challenge = await server.netrServerReqChallenge(peer, account.computerName, cc);
    if (!challenge.ok) throw new Error(JSON.stringify(challenge));
    const client = await prepareNetlogonAuthenticate3(vault, scope, pair.member, account.computerName, account.accountRid, cc, challenge.result, clock);
    if (!client.ok) throw new Error(JSON.stringify(client));
    return client.result;
  }
  return { scope, peer, vault, pair, account, server, start, advance: (ms: number) => { now += ms; } };
}
describe('Host-only Netlogon AES negotiation semantics', () => {
  it('verifies both endpoints with independent vault references and retains only private session material', async () => {
    const { server, peer, start } = await fixture();
    const { request, attempt } = await start();
    const result = await server.netrServerAuthenticate3(peer, request);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(JSON.stringify(result));
    const { response, material } = result.result;
    expect(response).toMatchObject({ accountRid: 1100, negotiateFlags: NETLOGON_NEG_SUPPORTS_AES });
    const client = attempt.finish(response);
    if (!client.ok) throw new Error(JSON.stringify(client));
    const summarize = (key: Uint8Array, seed: Uint8Array) => ({ key: [...key], seed: [...seed] });
    expect(await client.result.withMaterial(summarize)).toEqual(await material.withMaterial(summarize));
    expect(JSON.stringify(material)).toBe('{}');
    expect(attempt.finish(response)).toMatchObject({ ok: false });
    expect(await server.netrServerAuthenticate3(peer, request)).toMatchObject({ ok: false });
    client.result.dispose(); material.dispose();
    await expect(material.withMaterial(summarize)).rejects.toThrow();
  });
  it('consumes the challenge on failed authentication, rejects a modified client credential', async () => {
    const { server, peer, start } = await fixture();
    const { request, attempt } = await start();
    const tampered = request.clientCredential.slice(); tampered[0] ^= 1;
    expect(await server.netrServerAuthenticate3(peer, { ...request, clientCredential: tampered })).toMatchObject({ ok: false, status: 'STATUS_ACCESS_DENIED' });
    expect(await server.netrServerAuthenticate3(peer, request)).toMatchObject({ ok: false });
    attempt.dispose();
  });
  it('rejects a server credential mismatch and downgrade without producing client session material', async () => {
    const { server, peer, start } = await fixture();
    const first = await start();
    const a = await server.netrServerAuthenticate3(peer, first.request);
    if (!a.ok) throw new Error(JSON.stringify(a));
    const wrong = a.result.response.serverCredential.slice(); wrong[0] ^= 1;
    expect(first.attempt.finish({ ...a.result.response, serverCredential: wrong })).toMatchObject({ ok: false });
    expect(first.attempt.finish(a.result.response)).toMatchObject({ ok: false });
    a.result.material.dispose();
    const second = await start();
    expect(await server.netrServerAuthenticate3(peer, { ...second.request, negotiateFlags: 0 })).toMatchObject({ ok: false, status: 'STATUS_DOWNGRADE_DETECTED' });
    second.attempt.dispose();
    const third = await start();
    const b = await server.netrServerAuthenticate3(peer, third.request);
    if (!b.ok) throw new Error(JSON.stringify(b));
    expect(third.attempt.finish({ ...b.result.response, negotiateFlags: 0 })).toMatchObject({ ok: false, status: 'STATUS_DOWNGRADE_DETECTED' });
    b.result.material.dispose();
  });
  it('rejects missing, cross-runtime, expired and invalidated challenges', async () => {
    const { server, peer, start, advance, account } = await fixture();
    const first = await start();
    expect(await server.netrServerAuthenticate3({ ...peer, runtimeId: 'other' }, first.request)).toMatchObject({ ok: false });
    expect(await server.netrServerAuthenticate3({ ...peer, labId: 'other' }, first.request)).toMatchObject({ ok: false });
    advance(30_001);
    expect(await server.netrServerAuthenticate3(peer, first.request)).toMatchObject({ ok: false });
    first.attempt.dispose();
    const second = await start();
    account.reference = { ...account.reference, generation: 2 };
    expect(await server.netrServerAuthenticate3(peer, second.request)).toMatchObject({ ok: false, status: 'STATUS_NO_TRUST_SAM_ACCOUNT' });
    second.attempt.dispose();

    // The member-side reference is independently part of the pending
    // Authenticate3 fingerprint; replacing only that reference must also
    // invalidate a challenge, even when the DC reference is unchanged.
    account.reference = { ...account.reference, generation: 1 };
    const third = await start();
    account.memberReference = { ...account.memberReference, id: 'replacement-member-reference' };
    expect(await server.netrServerAuthenticate3(peer, third.request))
      .toMatchObject({ ok: false, status: 'STATUS_NO_TRUST_SAM_ACCOUNT' });
    third.attempt.dispose();
  });
  it('rejects disabled accounts, mismatched computer names and duplicate pending challenges', async () => {
    const { server, peer, account, start } = await fixture();
    account.enabled = false;
    expect(await server.netrServerReqChallenge(peer, account.computerName, randomClientChallenge())).toMatchObject({ ok: false, status: 'STATUS_NO_TRUST_SAM_ACCOUNT' });
    account.enabled = true;
    expect(await server.netrServerReqChallenge(peer, 'OTHER', randomClientChallenge())).toMatchObject({ ok: false });
    expect(await server.netrServerReqChallenge(peer, account.computerName, new Uint8Array(8))).toMatchObject({ ok: false, status: 'STATUS_INVALID_PARAMETER' });
    const first = await start();
    expect(await server.netrServerReqChallenge(peer, account.computerName, randomClientChallenge())).toMatchObject({ ok: false });
    account.enabled = false;
    expect(await server.netrServerAuthenticate3(peer, first.request)).toMatchObject({ ok: false });
    first.attempt.dispose();
  });
});
