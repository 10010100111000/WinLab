import { describe, expect, it } from 'vitest';
import {
  SMB2_COMMAND,
  SMB2_DIALECT,
  SMB2_STATUS,
  decodeSmb2Header,
  decodeSmb2NegotiateRequest,
  decodeSmb2NegotiateResponse,
  decodeSmb2SessionSetupRequest,
  decodeSmb2SessionSetupResponse,
  encodeSmb2ErrorResponse,
  encodeSmb2NegotiateRequest,
  encodeSmb2NegotiateResponse,
  encodeSmb2SessionSetupRequest,
  encodeSmb2SessionSetupResponse
} from './Smb2Wire';
import { encodeSpnegoAcceptCompleted, encodeSpnegoInitialToken } from './KerberosGssWire';

describe('Bounded SMB2.1 NEGOTIATE and SESSION_SETUP wire codec', () => {
  const clientGuid = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
  const serverGuid = Uint8Array.from({ length: 16 }, (_, index) => 0xf0 - index);
  const header = {
    command: SMB2_COMMAND.NEGOTIATE,
    status: 0,
    flags: 0,
    messageId: 7n,
    processId: 0xfeff,
    treeId: 0,
    sessionId: 0n,
    nextCommand: 0
  };

  it('encodes a client NEGOTIATE and selects SMB 2.1 without 3.x contexts', () => {
    const request = encodeSmb2NegotiateRequest({ messageId: 7n, clientGuid });
    const decoded = decodeSmb2NegotiateRequest(request);
    expect(decoded).toMatchObject({
      dialects: [SMB2_DIALECT.SMB_2_1, SMB2_DIALECT.SMB_2_0_2],
      securityMode: 1,
      capabilities: 0
    });
    expect(decoded.clientGuid).toEqual(clientGuid);

    const response = encodeSmb2NegotiateResponse(decoded.header, SMB2_DIALECT.SMB_2_1, serverGuid, 1000, 500);
    const parsed = decodeSmb2NegotiateResponse(response);
    expect(parsed).toMatchObject({
      dialect: SMB2_DIALECT.SMB_2_1,
      securityMode: 0,
      capabilities: 0,
      maxTransactSize: 4280,
      maxReadSize: 4280,
      maxWriteSize: 4280
    });
    expect(parsed.serverGuid).toEqual(serverGuid);
    expect(parsed.header.flags & 1).toBe(1);
  });

  it('round-trips a Kerberos SPNEGO SESSION_SETUP request and accept-completed response', () => {
    const apReq = Uint8Array.of(0x6e, 0x00, 0x30, 0x00);
    const spnego = encodeSpnegoInitialToken(apReq);
    const request = encodeSmb2SessionSetupRequest({ messageId: 8n, securityBuffer: spnego });
    const decoded = decodeSmb2SessionSetupRequest(request);
    expect(decoded).toMatchObject({
      flags: 0,
      securityMode: 1,
      capabilities: 0,
      previousSessionId: 0n
    });
    expect(decoded.securityBuffer).toEqual(spnego);

    const acceptorToken = encodeSpnegoAcceptCompleted();
    const response = encodeSmb2SessionSetupResponse(
      decoded.header, SMB2_STATUS.SUCCESS, 0x123456789abcn, acceptorToken
    );
    const parsed = decodeSmb2SessionSetupResponse(response);
    expect(parsed.header.status).toBe(SMB2_STATUS.SUCCESS);
    expect(parsed.header.sessionId).toBe(0x123456789abcn);
    expect(parsed.sessionFlags).toBe(0);
    expect(parsed.securityBuffer).toEqual(acceptorToken);
    expect(decodeSmb2Header(response, 'server').flags & 1).toBe(1);
  });

  it('encodes a bounded SMB2 error response while preserving command and message ID', () => {
    const request = encodeSmb2NegotiateRequest({ messageId: 42n, clientGuid });
    const requestHeader = decodeSmb2NegotiateRequest(request).header;
    const response = encodeSmb2ErrorResponse(requestHeader, SMB2_STATUS.NOT_SUPPORTED);
    const parsed = decodeSmb2Header(response, 'server');
    expect(parsed).toMatchObject({
      command: SMB2_COMMAND.NEGOTIATE,
      status: SMB2_STATUS.NOT_SUPPORTED,
      messageId: 42n,
      sessionId: 0n
    });
    expect(readU16(response, 64)).toBe(9);
  });

  it('rejects malformed headers, unsupported dialect contexts and invalid security buffers', () => {
    const request = encodeSmb2NegotiateRequest({ messageId: 1n, clientGuid });
    const badHeader = request.slice();
    badHeader[0] = 0;
    expect(() => decodeSmb2Header(badHeader, 'client')).toThrow(/protocol identifier/);

    const badContext = request.slice();
    const view = new DataView(badContext.buffer, badContext.byteOffset, badContext.byteLength);
    view.setUint32(92, 100, true);
    view.setUint16(96, 1, true);
    expect(() => decodeSmb2NegotiateRequest(badContext)).toThrow(/negotiate contexts/);

    const token = encodeSpnegoInitialToken(Uint8Array.of(0x6e, 0x00));
    const sessionSetup = encodeSmb2SessionSetupRequest({ messageId: 2n, securityBuffer: token });
    const badOffset = sessionSetup.slice();
    new DataView(badOffset.buffer, badOffset.byteOffset, badOffset.byteLength).setUint16(76, 89, true);
    expect(() => decodeSmb2SessionSetupRequest(badOffset)).toThrow(/security buffer offset/);

    const badDirection = sessionSetup.slice();
    new DataView(badDirection.buffer, badDirection.byteOffset, badDirection.byteLength).setUint32(16, 1, true);
    expect(() => decodeSmb2Header(badDirection, 'client')).toThrow(/unsupported flags/);

    const signedRequest = sessionSetup.slice();
    new DataView(signedRequest.buffer, signedRequest.byteOffset, signedRequest.byteLength).setUint32(16, 0x08, true);
    expect(() => decodeSmb2Header(signedRequest, 'client')).toThrow(/signing/);
  });
});

function readU16(data: Uint8Array, offset: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint16(offset, true);
}
