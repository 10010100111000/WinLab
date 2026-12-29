import { describe, expect, it } from 'vitest';
import { ntowfV1 } from './NetlogonCrypto';
import {
  NtlmV2ServerHandshake,
  computeNtlmV2Response,
  md5,
  ntowfV2,
  utf16le,
  verifyNtlmV2Response
} from './NtlmV2';

const hex = (bytes: Uint8Array) =>
  [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = (text: string) =>
  Uint8Array.from(text.match(/../g)!.map(pair => parseInt(pair, 16)));

describe('NTLMv2 primitives', () => {
  it('MD5 matches the RFC 1321 test suite', () => {
    expect(hex(md5(new Uint8Array()))).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect(hex(md5(new TextEncoder().encode('abc')))).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(hex(md5(new TextEncoder().encode('message digest'))))
      .toBe('f96b697d7cb7938d525a2f31aaf161d0');
  });

  it('NTOWFv2 matches the MS-NLMP worked example', () => {
    // MS-NLMP 4.2: User / Domain / Password.
    expect(hex(ntowfV2('Password', 'User', 'Domain')))
      .toBe('0c868a403bfd7a93a3001ef22ef02e3f');
  });
});

describe('NTLMv2 challenge/response handshake', () => {
  const user = 'alice';
  const domain = 'CONTOSO';
  const password = 'Password123!';
  const ntHash = () => ntowfV1(utf16le(password));

  it('verifies a correct response and derives matching session keys', () => {
    const server = new NtlmV2ServerHandshake(unhex('0123456789abcdef'));
    const exported = unhex('55555555555555555555555555555555');
    const response = computeNtlmV2Response(password, user, domain, server.serverChallenge, {
      clientChallenge: unhex('aaaaaaaaaaaaaaaa'),
      timestampFileTime: 0n,
      exportedSessionKey: exported
    });
    expect(response.ntChallengeResponse.length).toBeGreaterThan(16);
    expect(response.lmChallengeResponse.length).toBe(24);

    const result = server.verify(
      ntHash(), user, domain,
      response.ntChallengeResponse, response.encryptedRandomSessionKey
    );
    expect(result.ok).toBe(true);
    expect(result.sessionBaseKey?.length).toBe(16);
    // Server recovers the exact exported session key the client chose.
    expect(hex(result.exportedSessionKey!)).toBe(hex(exported));
  });

  it('rejects a response computed from the wrong password', () => {
    const server = new NtlmV2ServerHandshake(unhex('0123456789abcdef'));
    const response = computeNtlmV2Response('WrongPassword!', user, domain, server.serverChallenge);
    const result = server.verify(
      ntHash(), user, domain,
      response.ntChallengeResponse, response.encryptedRandomSessionKey
    );
    expect(result.ok).toBe(false);
    expect(result.sessionBaseKey).toBeUndefined();
    expect(result.exportedSessionKey).toBeUndefined();
  });

  it('rejects replaying a captured response against a fresh challenge', () => {
    const first = new NtlmV2ServerHandshake(unhex('0123456789abcdef'));
    const response = computeNtlmV2Response(password, user, domain, first.serverChallenge);
    expect(first.verify(ntHash(), user, domain, response.ntChallengeResponse).ok).toBe(true);

    // Same bytes, new server challenge: NTProofStr no longer matches.
    const second = new NtlmV2ServerHandshake(unhex('fedcba9876543210'));
    const replay = second.verify(
      ntHash(), user, domain,
      response.ntChallengeResponse, response.encryptedRandomSessionKey
    );
    expect(replay.ok).toBe(false);
  });

  it('consumes each server challenge exactly once', () => {
    const server = new NtlmV2ServerHandshake(unhex('0123456789abcdef'));
    const response = computeNtlmV2Response(password, user, domain, server.serverChallenge);
    expect(server.verify(ntHash(), user, domain, response.ntChallengeResponse).ok).toBe(true);
    // Even the genuine response cannot verify twice on one challenge.
    expect(server.verify(ntHash(), user, domain, response.ntChallengeResponse).ok).toBe(false);
  });

  it('rejects truncated and wrong-type responses without throwing', () => {
    const challenge = unhex('0123456789abcdef');
    expect(verifyNtlmV2Response(ntHash(), user, domain, challenge, new Uint8Array(10)).ok)
      .toBe(false);
    const response = computeNtlmV2Response(password, user, domain, challenge);
    const tampered = response.ntChallengeResponse.slice();
    tampered[16] = 2; // RespType
    expect(verifyNtlmV2Response(ntHash(), user, domain, challenge, tampered).ok).toBe(false);
  });
});
