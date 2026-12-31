import { describe, expect, it } from 'vitest';
import { inspectRegf, RegfFormatError } from './HiveCodec';

/** Minimal synthetic REGF image: one 4 KiB HBIN, an allocated root NK, and a free cell. */
function fixture() {
  const bytes = new Uint8Array(8192);
  const view = new DataView(bytes.buffer);
  const put = (offset: number, text: string) => {
    for (let i = 0; i < text.length; i++) bytes[offset + i] = text.charCodeAt(i);
  };
  put(0, 'regf');
  view.setUint32(4, 1, true);
  view.setUint32(8, 1, true);
  view.setUint32(20, 1, true);
  view.setUint32(24, 5, true);
  view.setUint32(32, 1, true);
  view.setUint32(36, 32, true);
  view.setUint32(40, 4096, true);
  view.setUint32(44, 1, true);
  put(4096, 'hbin');
  view.setUint32(4104, 4096, true);
  view.setInt32(4128, -88, true);
  put(4132, 'nk');
  view.setUint16(4134, 0x24, true);
  view.setUint16(4204, 4, true);
  put(4208, 'ROOT');
  view.setInt32(4216, 4096 - 32 - 88, true);
  let checksum = 0;
  for (let p = 0; p < 508; p += 4) checksum ^= view.getUint32(p, true);
  view.setUint32(508, checksum >>> 0, true);
  return bytes;
}

describe('REGF structural inspection', () => {
  it('parses the header, root NK and cell allocation without inventing data', () => {
    const image = inspectRegf(fixture());
    expect(image.header).toMatchObject({
      major: 1, minor: 5, rootCellOffset: 32, hbinBytes: 4096, rootName: 'ROOT'
    });
    expect(image.bins).toEqual([{ offset: 0, size: 4096, cells: 2 }]);
    expect(image.cells[0]).toMatchObject({ offset: 32, size: 88, allocated: true, signature: 'nk' });
    expect(image.cells[1].allocated).toBe(false);
  });
  it('rejects corrupt, dirty, truncated and out-of-bin images', () => {
    const broken = fixture();
    broken[4] = 2;
    expect(() => inspectRegf(broken)).toThrow(/Dirty REGF/);
    const tampered = fixture();
    tampered[508] ^= 1;
    expect(() => inspectRegf(tampered)).toThrow(/checksum/);
    const escaping = fixture();
    new DataView(escaping.buffer).setInt32(4128, -8192, true);
    expect(() => inspectRegf(escaping)).toThrow(/escapes its HBIN/);
    expect(() => inspectRegf(fixture().subarray(0, 5000))).toThrow(RegfFormatError);
  });
});
