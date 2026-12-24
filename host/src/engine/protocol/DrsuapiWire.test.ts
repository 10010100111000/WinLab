import { describe, expect, it } from 'vitest';
import {
  decodeDsBindRequest,
  decodeDsBindResponse,
  decodeDsUnbindRequest,
  decodeDsUnbindResponse,
  DRSUAPI_DS_BIND_GUID_W2K3,
  DRSUAPI_INTERFACE,
  encodeDsBindRequest,
  encodeDsBindResponse,
  encodeDsUnbindRequest,
  encodeDsUnbindResponse,
  type DrsuapiBindInfo,
  type DrsuapiPolicyHandle
} from './DrsuapiWire';

const info: DrsuapiBindInfo = {
  length: 52,
  supportedExtensions: 0x00000001,
  siteGuid: '11111111-2222-3333-4444-555555555555',
  pid: 0,
  replEpoch: 7,
  supportedExtensionsExt: 2,
  configDnGuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  supportedCapabilitiesExt: 4
};
const handle: DrsuapiPolicyHandle = {
  type: 0,
  uuid: '12345678-1234-4abc-8def-0123456789ab'
};

describe('MS-DRSR DRSUAPI NDR32 DsBind and DsUnbind', () => {
  it('uses the published DRSUAPI interface UUID and NDR mixed-endian GUID layout', () => {
    expect(DRSUAPI_INTERFACE).toEqual({
      uuid: 'e3514235-4b06-11d1-ab04-00c04fc2dcd2',
      major: 4,
      minor: 0
    });
    const encoded = encodeDsBindRequest({
      bindGuid: DRSUAPI_DS_BIND_GUID_W2K3,
      bindInfo: info
    });
    expect(Array.from(encoded.slice(0, 4))).toEqual([0x00, 0x00, 0x02, 0x00]);
    expect(Array.from(encoded.slice(4, 20))).toEqual([
      0x9c, 0xb9, 0xfa, 0x6a, 0x26, 0x6e, 0xc8, 0x46,
      0xa3, 0x62, 0x5a, 0x0c, 0x5b, 0x7d, 0x5d, 0x71
    ]);
    expect(decodeDsBindRequest(encoded)).toEqual({
      bindGuid: DRSUAPI_DS_BIND_GUID_W2K3,
      bindInfo: info
    });
  });

  it('round-trips DsBind response pointer, versioned extension and policy handle', () => {
    const encoded = encodeDsBindResponse({ bindInfo: info, bindHandle: handle, status: 0 });
    const decoded = decodeDsBindResponse(encoded);
    expect(decoded).toEqual({ bindInfo: info, bindHandle: handle, status: 0 });
    expect(encoded.length).toBe(4 + 8 + 52 + 20 + 4);
  });

  it('supports legacy 24/28/32/48-byte extension structures and null input pointers', () => {
    for (const length of [24, 28, 32, 48] as const) {
      const value: DrsuapiBindInfo = {
        length,
        supportedExtensions: 1,
        siteGuid: '00000000-0000-0000-0000-000000000001',
        pid: 123,
        ...(length >= 28 ? { replEpoch: 2 } : {}),
        ...(length >= 32 ? { supportedExtensionsExt: 1 } : {}),
        ...(length >= 48 ? { configDnGuid: '00000000-0000-0000-0000-000000000002' } : {})
      };
      expect(decodeDsBindRequest(encodeDsBindRequest({ bindGuid: null, bindInfo: value })))
        .toEqual({ bindGuid: null, bindInfo: value });
    }
    expect(decodeDsBindRequest(encodeDsBindRequest({ bindGuid: null, bindInfo: null })))
      .toEqual({ bindGuid: null, bindInfo: null });
  });

  it('round-trips DsUnbind policy handles and clears the server handle on success', () => {
    expect(decodeDsUnbindRequest(encodeDsUnbindRequest(handle))).toEqual(handle);
    const response = decodeDsUnbindResponse(encodeDsUnbindResponse({
      type: 0,
      uuid: '00000000-0000-0000-0000-000000000000'
    }, 0));
    expect(response).toEqual({
      bindHandle: { type: 0, uuid: '00000000-0000-0000-0000-000000000000' },
      status: 0
    });
  });

  it('rejects unsupported extension sizes, mismatched subcontext sizes and truncated handles', () => {
    const invalidLength = new Uint8Array([0x00,0x00,0x02,0x00, 0,0,0,0, 0,0,0,0, 0,0,0,0]);
    expect(() => decodeDsBindRequest(invalidLength)).toThrow();
    const mismatched = encodeDsBindRequest({ bindGuid: null, bindInfo: info });
    mismatched[8] = 0x30;
    expect(() => decodeDsBindRequest(mismatched)).toThrow(/subcontext size/);
    expect(() => decodeDsUnbindRequest(new Uint8Array(12))).toThrow();
  });
});
