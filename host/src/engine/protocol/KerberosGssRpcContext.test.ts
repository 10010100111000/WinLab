import { describe, expect, it } from 'vitest';
import { KerberosGssRpcContext } from './KerberosGssRpcContext';

function bytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.trim().split(/\s+/).map(value => Number.parseInt(value, 16)));
}
function hex(data: Uint8Array): string {
  return Array.from(data, value => value.toString(16).padStart(2, '0')).join('');
}
const key = bytes('61 3f 2d fa bd 35 d1 7d 86 b0 0c f1 00 1c e9 45 8b f3 79 c1 d3 92 1b bf dc d2 de 87 82 be c5 40');
const confounder = bytes('ae b6 3f 1d b8 e2 cb 61 54 88 67 a0 e4 07 4e 85');
const pduHeader = bytes('05 00 00 03 10 00 00 00 fc 00 4c 00 03 00 00 00 8c 00 00 00 01 00 0c 00');
const rpcBody = bytes(
  '00 00 00 00 1b c1 04 a4 0f 04 6e 43 bd 2a 4b 27 22 09 28 07 01 00 00 00 01 00 00 00 00 00 00 00 ' +
  'e4 04 00 00 09 04 00 00 00 00 00 00 01 00 00 00 06 00 00 00 01 00 00 00 00 00 02 00 00 00 00 00 01 ' +
  '00 00 00 00 00 00 00 00 00 02 00 00 00 00 00 12 00 00 00 00 00 00 00 00 00 00 00 00 00 12 00 00 ' +
  '00 00 00 00 00 44 00 43 00 3d 00 63 00 6f 00 6e 00 74 00 6f 00 73 00 6f 00 2c 00 44 00 43 00 3d ' +
  '00 63 00 6f 00 6d 00 00 00 00 00 00 00'
);
const secTrailer = bytes('09 06 04 00 00 00 00 00');
const expectedBody = bytes(
  '7c df f8 e5 6c 53 23 e9 9c 15 b4 ad 06 a8 b9 01 d2 13 e6 71 4c 4c d1 82 3a 76 f2 b1 42 c9 75 20 ' +
  'c5 c8 38 ce 91 ed 2a 9c 2b 76 2c 57 97 de aa 6e b8 80 9b 64 ed 57 1a 6f 74 a1 b8 bd 70 c0 ee e5 ' +
  'b0 a4 ce 15 7b 4f 41 08 ee 23 3b 77 09 56 0e 33 9e 6c 00 8f ba 4d 07 5b 1f 2c 26 99 92 91 74 68 ' +
  'bf cf b6 d1 ba 42 e3 c9 94 33 ed f0 34 92 21 bd 60 00 05 3b fc 65 31 38 48 cb d8 1e 54 54 18 be ' +
  'b4 bc 08 58 1b 24 96 04 c9 c6 f1 24 fc 2c c0'
);
const expectedToken = bytes(
  '05 04 06 ff 00 10 00 1c 00 00 00 00 60 29 8e d4 f8 b9 99 4a 4f de 41 9c 2b 74 bb e9 3e f0 47 d5 ' +
  '9d 9b ca 3a 10 ee 1f e9 33 c1 2a 2f 60 48 89 f4 ab d7 45 21 d5 3c 2a 6f 75 94 a3 09 f1 7f aa e9 ' +
  '95 7d aa b7 9f d4 46 fe 9b 74 a1 00'
);
const associationId = 'kerberos-gss-rpc-test';
const rpcProtection = { pduHeader, secTrailer };

function deterministicCrypto(): Crypto {
  return {
    subtle: globalThis.crypto.subtle,
    getRandomValues<T extends ArrayBufferView>(array: T): T {
      new Uint8Array(array.buffer, array.byteOffset, array.byteLength).set(confounder);
      return array;
    }
  } as Crypto;
}

describe('Kerberos GSS RPC privacy context', () => {
  it('matches the MS-KILE AES256 GSS_WrapEx DCE/RPC test vector', async () => {
    const client = new KerberosGssRpcContext({
      baseKey: key,
      associationId,
      contextId: 0,
      role: 'client',
      sendSequence: 0x60298ed4,
      receiveSequence: 0,
      acceptorSubkey: true,
      authenticationService: 0x09,
      cryptoProvider: deterministicCrypto()
    });
    const protectedMessage = await client.protect(associationId, rpcBody, rpcProtection);
    expect(protectedMessage.data).toEqual(expectedBody);
    expect(protectedMessage.token).toEqual(expectedToken);
    expect(client.getTokenLength(rpcBody.length)).toBe(76);
  });

  it('unwraps the client vector and protects the response in the reverse direction', async () => {
    const client = new KerberosGssRpcContext({
      baseKey: key, associationId, contextId: 0, role: 'client',
      sendSequence: 0x60298ed4, receiveSequence: 0, acceptorSubkey: true, authenticationService: 0x09
    });
    const server = new KerberosGssRpcContext({
      baseKey: key, associationId, contextId: 0, role: 'server',
      sendSequence: 0, receiveSequence: 0x60298ed4, acceptorSubkey: true, authenticationService: 0x09
    });
    const protectedMessage = await client.protect(associationId, rpcBody, rpcProtection);
    expect(await server.unprotect(associationId, protectedMessage.data, protectedMessage.token, rpcProtection))
      .toEqual(rpcBody);

    const responseHeader = pduHeader.slice();
    responseHeader[2] = 0x02;
    const responseBody = bytes('01 02 03 04 05 06 07 08 09');
    const responseTrailer = secTrailer.slice();
    const response = await server.protect(associationId, responseBody, {
      pduHeader: responseHeader,
      secTrailer: responseTrailer
    });
    expect(await client.unprotect(associationId, response.data, response.token, {
      pduHeader: responseHeader,
      secTrailer: responseTrailer
    })).toEqual(responseBody);
  });

  it('rejects header tampering and disposes the context', async () => {
    const client = new KerberosGssRpcContext({
      baseKey: key, associationId, contextId: 0, role: 'client',
      sendSequence: 0x60298ed4, receiveSequence: 0, acceptorSubkey: true, authenticationService: 0x09,
      cryptoProvider: deterministicCrypto()
    });
    const server = new KerberosGssRpcContext({
      baseKey: key, associationId, contextId: 0, role: 'server',
      sendSequence: 0, receiveSequence: 0x60298ed4, acceptorSubkey: true, authenticationService: 0x09
    });
    const protectedMessage = await client.protect(associationId, rpcBody, rpcProtection);
    const tamperedHeader = pduHeader.slice();
    tamperedHeader[12] ^= 0x01;
    await expect(server.unprotect(associationId, protectedMessage.data, protectedMessage.token, {
      pduHeader: tamperedHeader,
      secTrailer
    })).rejects.toThrow();
    expect(server.disposed).toBe(true);
  });
});
