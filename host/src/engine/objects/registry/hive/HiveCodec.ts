/**
 * Strict, read-only REGF structure inspector. Reference: libyal/libregf
 * "Windows NT Registry File (REGF) format", sections 2-4.
 * This is NOT a Windows hive writer or a replacement for log replay.
 */
export interface HiveBin { readonly offset: number; readonly size: number; readonly cells: number }
export interface HiveCell { readonly offset: number; readonly size: number; readonly allocated: boolean; readonly signature: string }
export interface RegfHeader {
  readonly major: number;
  readonly minor: number;
  readonly primarySequence: number;
  readonly secondarySequence: number;
  readonly rootCellOffset: number;
  readonly hbinBytes: number;
  readonly rootName: string;
}

export interface RegfInspection {
  readonly header: RegfHeader;
  readonly bins: readonly HiveBin[];
  readonly cells: readonly HiveCell[];
}

export class RegfFormatError extends Error {
  constructor(message: string) { super(message); this.name = 'RegfFormatError'; }
}

const HEADER_LENGTH = 4096;
const BLOCK_SIZE = 4096;
const readAscii = (bytes: Uint8Array, offset: number, size: number) =>
  String.fromCharCode(...bytes.subarray(offset, offset + size));

function fail(message: string): never { throw new RegfFormatError(message); }

/**
 * Validate physical layout before returning any cell metadata. In particular
 * a dirty hive cannot be inspected as a coherent recovered image without its
 * transaction log. Offsets are relative to the first HBIN at file offset 4096.
 */
export function inspectRegf(bytes: Uint8Array): RegfInspection {
  if (bytes.byteLength < HEADER_LENGTH + BLOCK_SIZE) fail('Truncated REGF header or first HBIN.');
  const d = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (readAscii(bytes, 0, 4) !== 'regf') fail('Missing REGF signature.');
  const primary = d.getUint32(4, true), secondary = d.getUint32(8, true);
  if (primary !== secondary) fail('Dirty REGF hive: recovery from transaction logs is required.');
  const major = d.getUint32(20, true), minor = d.getUint32(24, true);
  if (major !== 1 || minor < 2 || minor > 6) fail('Unsupported REGF format version.');
  if (d.getUint32(28, true) !== 0) fail('REGF input is a transaction log, not a hive.');
  let checksum = 0;
  for (let p = 0; p < 508; p += 4) checksum ^= d.getUint32(p, true);
  if ((checksum >>> 0) !== d.getUint32(508, true)) fail('Invalid REGF header checksum.');
  const rootCellOffset = d.getUint32(36, true);
  const hbinBytes = d.getUint32(40, true);
  if (!hbinBytes || hbinBytes % BLOCK_SIZE !== 0 || hbinBytes > bytes.byteLength - HEADER_LENGTH)
    fail('Invalid or truncated HBIN area.');
  const bins: HiveBin[] = [];
  const cells: HiveCell[] = [];
  let pos = HEADER_LENGTH;
  const end = HEADER_LENGTH + hbinBytes;
  while (pos < end) {
    if (pos + 32 > end || readAscii(bytes, pos, 4) !== 'hbin') fail('Invalid HBIN signature.');
    const relative = d.getUint32(pos + 4, true), size = d.getUint32(pos + 8, true);
    if (relative !== pos - HEADER_LENGTH || size < BLOCK_SIZE ||
        size % BLOCK_SIZE !== 0 || size > end - pos) fail('Invalid HBIN offset or length.');
    let next = pos + 32, count = 0;
    const binEnd = pos + size;
    while (next < binEnd) {
      if (next + 4 > binEnd) fail('Truncated hive cell.');
      const signedLength = d.getInt32(next, true);
      if (signedLength === 0 || signedLength === -2147483648) fail('Invalid hive cell length.');
      const length = Math.abs(signedLength);
      if (length < 8 || length % 8 !== 0 || length > binEnd - next)
        fail('Hive cell escapes its HBIN.');
      cells.push({
        offset: next - HEADER_LENGTH, size: length, allocated: signedLength < 0,
        signature: length >= 6 ? readAscii(bytes, next + 4, 2) : ''
      });
      count++;
      next += length;
    }
    if (next !== binEnd) fail('HBIN does not end on a cell boundary.');
    bins.push({ offset: relative, size, cells: count });
    pos = binEnd;
  }
  const root = cells.find(c => c.offset === rootCellOffset);
  if (!root || !root.allocated || root.signature !== 'nk' || root.size < 4 + 76)
    fail('Root cell is missing or is not an allocated NK key.');
  const absolute = HEADER_LENGTH + root.offset + 4; // skip signed cell length
  const flags = d.getUint16(absolute + 2, true);
  const nameBytes = d.getUint16(absolute + 72, true);
  if (nameBytes > root.size - 4 - 76) fail('Root NK name exceeds its cell.');
  if (!(flags & 0x20) && nameBytes % 2 !== 0) fail('Invalid UTF-16 NK name length.');
  const name = bytes.subarray(absolute + 76, absolute + 76 + nameBytes);
  const rootName = (flags & 0x20)
    ? new TextDecoder('windows-1252').decode(name)
    : new TextDecoder('utf-16le').decode(name);
  return {
    header: { major, minor, primarySequence: primary, secondarySequence: secondary,
      rootCellOffset, hbinBytes, rootName },
    bins, cells
  };
}
