import { describe, expect, it } from 'vitest';
import { decodeRpcAuthBind, encodeRpcAuthBind, getRpcAuthService } from './RpcAuthBindWire';
import { NDR32, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';

const bind: RpcPdu = {
  type: 'bind',
  callId: 1,
  maxXmit: RPC_MAX_FRAGMENT,
  maxRecv: RPC_MAX_FRAGMENT,
  associationGroup: 0,
  supportsHeaderSigning: true,
  contexts: [{
    id: 0,
    abstract: { uuid: '12345678-1234-abcd-ef00-01234567cffb', major: 1, minor: 0 },
    transfers: [NDR32]
  }]
};

describe('generic RPC authentication BIND verifier', () => {
  it('round-trips a Kerberos GSS BIND token with standard four-byte alignment', () => {
    const token = Uint8Array.of(0x60, 0x21, 0x30, 0x1f, 0x01, 0x00);
    const packet = encodeRpcAuthBind(bind, 0x10, 6, 0x12345678, token, 4);
    expect(getRpcAuthService(packet)).toBe(0x10);
    const decoded = decodeRpcAuthBind(packet, 4);
    expect(decoded).toMatchObject({
      pdu: bind,
      authenticationService: 0x10,
      authenticationLevel: 6,
      authContextId: 0x12345678
    });
    expect(decoded.token).toEqual(token);
    const trailerOffset = packet.length - token.length - 8;
    expect(trailerOffset % 4).toBe(0);
  });

  it('supports the legacy sixteen-byte provider alignment and rejects malformed trailers', () => {
    const token = Uint8Array.of(0x01, 0x02, 0x03, 0x04);
    const packet = encodeRpcAuthBind(bind, 0x44, 6, 7, token, 16);
    expect(decodeRpcAuthBind(packet, 16).token).toEqual(token);
    expect(() => decodeRpcAuthBind(packet, 4)).toThrow();
    const bad = packet.slice();
    bad[bad.length - token.length - 6] = 0xff;
    expect(() => decodeRpcAuthBind(bad, 16)).toThrow();
  });
});
