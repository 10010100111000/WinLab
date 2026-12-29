import { describe, expect, it } from 'vitest';
import {
  kerberosAesCtsDecrypt,
  kerberosAesCtsEncrypt,
  kerberosAesChecksum,
  kerberosAesVerifyChecksum,
  kerberosAesDecrypt,
  kerberosAesEncrypt,
  kerberosAesStringToKey,
  kerberosComputerSalt,
  kerberosNfold,
  kerberosUserSalt
} from './KerberosAesCrypto';

const hex = (value: string) => Uint8Array.from(value.trim().split(/\s+/).flatMap(part =>
  part.match(/../g)!.map(byte => parseInt(byte, 16))
));
const toHex = (value: Uint8Array) => [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');

describe('Kerberos RFC 3961 / RFC 3962 AES cryptography', () => {
  it('matches RFC 3961 n-fold test vectors', () => {
    expect(toHex(kerberosNfold(new TextEncoder().encode('012345'), 8)))
      .toBe('be072631276b1955');
    expect(toHex(kerberosNfold(new TextEncoder().encode('password'), 7)))
      .toBe('78a07b6caf85fa');
  });

  it('matches RFC 3962 PBKDF2 plus DK string-to-key vectors', async () => {
    const salt = 'ATHENA.MIT.EDUraeburn';
    expect(toHex(await kerberosAesStringToKey('password', salt, 16, 1)))
      .toBe('42263c6e89f4fc28b8df68ee09799f15');
    expect(toHex(await kerberosAesStringToKey('password', salt, 32, 1)))
      .toBe('fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161');
  });

  it('matches the Microsoft KILE AES128 key-creation vector', async () => {
    const password = '\uFFFF'.repeat(120);
    const passwordBytes = new TextEncoder().encode(password);
    const saltBytes = new TextEncoder().encode('DOMAIN.COMhostclient.domain.com');
    const passwordKey = await crypto.subtle.importKey('raw', passwordBytes.buffer, 'PBKDF2', false, ['deriveBits']);
    const intermediate = new Uint8Array(await crypto.subtle.deriveBits({
      name: 'PBKDF2', salt: saltBytes.buffer, iterations: 1000, hash: 'SHA-1'
    }, passwordKey, 128));
    expect(toHex(intermediate)).toBe('c7730daa23521bc16ab83cbee3b37f41');
    const key = await kerberosAesStringToKey(password, 'DOMAIN.COMhostclient.domain.com', 16, 1000);
    expect(toHex(key)).toBe('b82ee122531c2d94821ac755bccb5879');
  });

  it('matches RFC 3962 CTS ordering for a complete multi-block message', async () => {
    const key = new TextEncoder().encode('chicken teriyaki');
    const plaintext = hex(
      '49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 ' +
      '20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43'
    );
    const expected = hex(
      '39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 ' +
      '97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84'
    );
    const encrypted = await kerberosAesCtsEncrypt(key, plaintext);
    expect(encrypted).toEqual(expected);
    expect(await kerberosAesCtsDecrypt(key, encrypted)).toEqual(plaintext);
  });

  it('matches RFC 3962 AES CBC ciphertext-stealing vector for a partial final block', async () => {
    const key = new TextEncoder().encode('chicken teriyaki');
    const plaintext = hex('49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20');
    const expected = hex('c6 35 35 68 f2 bf 8c b4 d8 a5 80 36 2d a7 ff 7f 97');
    const encrypted = await kerberosAesCtsEncrypt(key, plaintext);
    expect(encrypted).toEqual(expected);
    expect(await kerberosAesCtsDecrypt(key, encrypted)).toEqual(plaintext);
  });

  it('matches RFC 3962 AES CBC ciphertext-stealing vector for a multi-block partial message', async () => {
    const key = new TextEncoder().encode('chicken teriyaki');
    const plaintext = hex(
      '49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 ' +
      '47 65 6e 65 72 61 6c 20 47 61 75 27 73 20'
    );
    const expected = hex(
      'fc 00 78 3e 0e fd b2 c1 d4 45 d4 c8 ef f7 ed 22 ' +
      '97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5'
    );
    const encrypted = await kerberosAesCtsEncrypt(key, plaintext);
    expect(encrypted).toEqual(expected);
    expect(await kerberosAesCtsDecrypt(key, encrypted)).toEqual(plaintext);
  });

  it('uses key-usage-separated AES encryption and verifies integrity', async () => {
    const key = await kerberosAesStringToKey('Correct-Horse-Battery-Staple', 'CORP.EXAMPLE.TESTalice', 32);
    const plaintext = new TextEncoder().encode('AS-REP encrypted part test payload');
    const encrypted = await kerberosAesEncrypt(key, 3, plaintext);
    expect(await kerberosAesDecrypt(key, 3, encrypted)).toEqual(plaintext);
    await expect(kerberosAesDecrypt(key, 8, encrypted)).rejects.toThrow(/integrity/i);
    const tampered = encrypted.slice();
    tampered[tampered.length - 1] ^= 1;
    await expect(kerberosAesDecrypt(key, 3, tampered)).rejects.toThrow(/integrity/i);
  });

  it('matches RFC 3961 keyed checksum derivation and rejects altered request bodies', async () => {
    const aes128 = await kerberosAesStringToKey('TGS-Checksum-Password!2026', 'CORP.EXAMPLE.TESTalice', 16);
    const aes256 = await kerberosAesStringToKey('TGS-Checksum-Password!2026', 'CORP.EXAMPLE.TESTalice', 32);
    const body = new TextEncoder().encode('DER-encoded KDC-REQ-BODY');
    const checksum128 = await kerberosAesChecksum(aes128, 6, body);
    const checksum256 = await kerberosAesChecksum(aes256, 6, body);
    expect(checksum128).toHaveLength(12);
    expect(checksum256).toHaveLength(12);
    expect(await kerberosAesVerifyChecksum(aes128, 6, body, checksum128)).toBe(true);
    expect(await kerberosAesVerifyChecksum(aes256, 6, body, checksum256)).toBe(true);
    expect(await kerberosAesVerifyChecksum(aes128, 7, body, checksum128)).toBe(false);
    const modified = body.slice();
    modified[0] ^= 1;
    expect(await kerberosAesVerifyChecksum(aes128, 6, modified, checksum128)).toBe(false);
    expect(await kerberosAesVerifyChecksum(aes128, 6, body, checksum128.slice(0, 11))).toBe(false);
    aes128.fill(0);
    aes256.fill(0);
    checksum128.fill(0);
    checksum256.fill(0);
  });

  it('uses the Microsoft KILE account salt conventions', () => {
    expect(kerberosUserSalt('corp.example.test', 'Alice'))
      .toBe('CORP.EXAMPLE.TESTAlice');
    expect(kerberosComputerSalt('corp.example.test', 'WS01$'))
      .toBe('CORP.EXAMPLE.TESThostws01.corp.example.test');
  });
});
