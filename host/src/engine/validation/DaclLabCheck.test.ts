
import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
registerBuiltinPlugins(hostPlugins);
const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const ADMIN_USER = 'S-1-5-21-111-222-333-1002';
const READERS = 'S-1-5-21-111-222-333-1005';
const EDITORS = 'S-1-5-21-111-222-333-1006';
const OPERATORS = 'S-1-5-21-111-222-333-1007';
const ADMIN = 'S-1-5-32-544'; const SYSTEM = 'S-1-5-18'; const USERS = 'S-1-5-32-545';
const users = [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB },
  { name: 'labadmin', sid: ADMIN_USER }];
function answersFs(file: string, text: string) {
  return { drives: { C: { type: 'dir', name: '', children: { users: {
    type: 'dir', name: 'Users', children: { labadmin: {
      type: 'dir', name: 'labadmin', children: {
        [file]: { type: 'file', name: file, content: text } } } } } } } } };
}
const priv = (name: string, enabled = true, luid = 23, attributes = 3) =>
  ({ name, enabled, luid, attributes });
const e = (action: string, name: string, sid: string, detail: string,
  extra: Record<string, unknown> = {}) => ({
  action, detail, ok: true, principalName: name, principalSid: sid,
  tokenSids: [USERS, sid], denyOnlySids: [] as string[],
  integrityLevel: 'Medium', isElevated: false,
  authenticationId: { lowPart: 1001, highPart: 0 },
  privileges: [priv('SeChangeNotifyPrivilege')], ...extra });
const auth = (n: number) => ({ authenticationId: { lowPart: n, highPart: 0 } });


const audit = [
  e('read', 'alice', ALICE, 'C:\\WinLab-DACL\\report.txt'),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\report.txt', { ok: false }),
  e('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-DACL\\report.txt'),
  e('demo-mask', 'labadmin', ADMIN_USER, 'demo'),
  e('demo-generic', 'labadmin', ADMIN_USER, 'demo'),
  e('demo-manual', 'labadmin', ADMIN_USER, 'demo'),
  e('demo-order', 'labadmin', ADMIN_USER, 'demo'),
  e('icacls-verify', 'labadmin', ADMIN_USER, 'C:\\WinLab-DACL'),
  e('demo-group-attr', 'labadmin', ADMIN_USER, 'demo'),
  e('inspector', 'labadmin', ADMIN_USER, 'open', { denyOnlySids: [ADMIN] }),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\edit.txt', { ok: false }),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\edit.txt'),
  e('read', 'alice', ALICE, 'C:\\WinLab-DACL\\edit.txt'),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\edit.txt', { ok: false }),
  e('demo-maximum', 'labadmin', ADMIN_USER, 'demo'),
  e('handle-open', 'alice', ALICE, 'C:\\WinLab-DACL\\handle.txt'),
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-DACL\\handle.txt',
    { oldSddl: `O:BAG:BAD:P(A;;FR;;;${ALICE})`, newSddl: 'O:BAG:BAD:P(A;;FA;;;SY)' }),
  e('handle-read', 'alice', ALICE, 'C:\\WinLab-DACL\\handle.txt'),
  e('read', 'alice', ALICE, 'C:\\WinLab-DACL\\handle.txt', { ok: false }),
  e('handle-close', 'alice', ALICE, 'C:\\WinLab-DACL\\handle.txt'),
  e('demo-types', 'labadmin', ADMIN_USER, 'demo'),
  e('get-acl-registry', 'labadmin', ADMIN_USER, 'HKLM\\SOFTWARE\\WinLab\\DaclDemo'),
  e('sdshow', 'labadmin', ADMIN_USER, 'WinLabDemo'),
  e('demo-review', 'labadmin', ADMIN_USER, 'demo'),
  e('read', 'alice', ALICE, 'C:\\WinLab-DACL\\review.txt'),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\review.txt'),
  e('write', 'bob', BOB, 'C:\\WinLab-DACL\\review.txt', { ok: false }),
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-DACL\\review.txt',
    { oldSddl: `O:BAG:BAD:P(D;;WD;;;${BOB})(A;;FR;;;${BOB})`,
       newSddl: `O:BAG:BAD:P(D;;WD;;;${BOB})` }),
  e('read', 'bob', BOB, 'C:\\WinLab-DACL\\review.txt', { ok: false }),
  e('read', 'alice', ALICE, 'C:\\WinLab-DACL\\review.txt')
];
const sec = (aces: unknown[]) => ({ owner: ADMIN, aces });
const snap = { audit, users,
  groups: [{ name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] }],
  report: sec([{ sid: SYSTEM, type: 'allow', rights: 'F' },
    { sid: ADMIN, type: 'allow', rights: 'F' },
    { sid: READERS, type: 'allow', rights: 'R' }]),
  edit: sec([{ sid: READERS, type: 'allow', rights: 'R' }]),
  handle: sec([{ sid: ADMIN, type: 'allow', rights: 'F' }]),
  review: sec([{ sid: BOB, type: 'deny', rights: 'WD' },
    { sid: READERS, type: 'allow', rights: 'R' }]),
  demos: {
    mask: { combined: 3, readOnly: { granted: true, grantedMask: 3, remaining: 0 }, readWrite: { granted: false, grantedMask: 1, remaining: 2 } },
    generic: { mapping: {
        file: { read: 0x120089, write: 0x120116, execute: 0x1200a0, all: 0x1f01ff },
        registry: { read: 0x20019, write: 0x20006, execute: 0x20019, all: 0xf003f },
        service: { read: 0x2008d, write: 0x20032, execute: 0x20170, all: 0xf01ff } },
      narrowReadData: { granted: true, grantedMask: 3, remaining: 0 }, narrowGenericRead: { granted: false, grantedMask: 1, remaining: 128 },
      reportGenericRead: { granted: true, grantedMask: 3, remaining: 0 } },
    manual: { twoAllows: { granted: true, grantedMask: 3, remaining: 0 }, denySecond: { granted: false, grantedMask: 1, remaining: 2 },
      wrongBit: { granted: false, grantedMask: 1, remaining: 2 }, readOnly: { granted: true, grantedMask: 3, remaining: 0 } },
    order: { orderA: { r1: { granted: true, grantedMask: 3, remaining: 0 }, r2: { granted: false, grantedMask: 1, remaining: 2 }, r3: { granted: false, grantedMask: 1, remaining: 2 } },
      orderB: { r1: { granted: true, grantedMask: 3, remaining: 0 }, r2: { granted: true, grantedMask: 3, remaining: 0 }, r3: { granted: true, grantedMask: 3, remaining: 0 } },
      reportCanonical: true },
    'group-attr': {
      enabled: { allowOnly: { granted: true, grantedMask: 3, remaining: 0 }, denyThenAllow: { granted: false, grantedMask: 1, remaining: 1 } },
      disabled: { allowOnly: { granted: false, grantedMask: 1, remaining: 1 }, denyThenAllow: { granted: true, grantedMask: 3, remaining: 0 } },
      denyOnly: { allowOnly: { granted: false, grantedMask: 1, remaining: 1 }, denyThenAllow: { granted: false, grantedMask: 1, remaining: 1 } } },
    maximum: { explicit: { granted: false, grantedMask: 1, remaining: 2 },
      maximum: { granted: true, grantedMask: 1, remaining: 0 } },
    types: { mapping: { file: { all: 0x1f01ff }, registry: { all: 0xf003f },
        service: { all: 0xf01ff } },
      semantics: { file: 'FILE_WRITE_DATA', registry: 'KEY_SET_VALUE',
        service: 'SERVICE_CHANGE_CONFIG' } },
    review: { alice: { read: { granted: true, grantedMask: 3, remaining: 0 }, write: { granted: false, grantedMask: 1, remaining: 2 }, readWrite: { granted: false, grantedMask: 1, remaining: 2 } },
      bob: { read: { granted: true, grantedMask: 3, remaining: 0 }, write: { granted: false, grantedMask: 1, remaining: 2 }, readWrite: { granted: false, grantedMask: 1, remaining: 2 } } } } };
const sam = { audit: [] };
const answerText = [
  'T2 request 0x3, remaining 0x2',
  'T3 FILE_GENERIC_READ 0x00120089',
  'T4 granted denied denied granted'
].join('\n');

import { WINDOWS_DACL_LAB } from '../../labs/presets/windows-dacl';
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText, samAudit: unknown = sam) {
  const lab = buildLabRecordFromSpec(WINDOWS_DACL_LAB);
  const world = new LabWorld({ id: 'lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.dacl', snapshot);
  machine.setVolatile('lab.sam', samAudit);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab16-answers.txt', answers));
  const t = WINDOWS_DACL_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
const MODES = ['identity','mask','generic','manual','order','group-attr','edit','maximum-handle','types','review'];

describe('Lab 16 DACL checks', () => {
  it('all modes pass on real-operation evidence', async () => {
    for (const mode of MODES) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
    }
  });
  it('maximum-handle fails when the handle read only happened before revocation', async () => {
    const early = { ...snap, audit: snap.audit.map(a =>
      a.action === 'handle-read' ? { ...a, ok: false } : a) };
    expect((await checkMode('maximum-handle', early)).passed).toBe(false);
  });
});
