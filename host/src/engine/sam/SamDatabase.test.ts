import { describe, expect, it } from 'vitest';
import { buildDefaultSam } from './SamDatabase';
import { allocateRid } from './RidAllocator';

describe('SAM database identity', () => {
  it('keeps installation identity and allocates monotonically across reload', () => {
    const sam = buildDefaultSam('server-01');
    expect(sam.machineSid).toMatch(/^S-1-5-21-\d+-\d+-\d+$/);
    expect(sam.users.administrator.sid).toBe(sam.machineSid + '-500');
    expect(allocateRid(sam)).toBe(1002);
    const restored = structuredClone(sam);
    expect(restored.machineSid).toBe(sam.machineSid);
    expect(allocateRid(restored)).toBe(1003);
    expect(buildDefaultSam('server-01').machineSid).not.toBe(sam.machineSid);
  });
  it('rejects exhausted RID allocation without changing state', () => {
    const sam = buildDefaultSam('server-01');
    sam.nextRid = 0xffffffff;
    expect(() => allocateRid(sam)).toThrow(RangeError);
    expect(sam.nextRid).toBe(0xffffffff);
  });
});
