import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SACL_LAB } from '../../labs/presets/windows-sacl';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const LABADMIN = 'S-1-5-21-111-222-333-1002';
const entry = (action: string, name: string, detail: string, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: name,
  principalSid: name === 'alice' ? ALICE : name === 'bob' ? BOB : LABADMIN,
  isElevated: false, policy: 0, events: [] as number[], ...extra
});
const reportSec = {
  owner: LABADMIN, protected: true,
  aces: [
    { sid: 'S-1-5-32-544', type: 'allow', rights: 'F' },
    { sid: 'S-1-5-18', type: 'allow', rights: 'F' },
    { sid: ALICE, type: 'allow', rights: 'RD,RA,RC' },
    { sid: BOB, type: 'allow', rights: 'RD,WD,AD,RC' }
  ],
  sacl: [
    { sid: ALICE, type: 'failure', rights: 'RD,WD,AD' },
    { sid: BOB, type: 'success', rights: 'WD,AD' },
    { sid: LABADMIN, type: 'success', rights: 'WDAC' }
  ]
};
const practiceSec = {
  owner: LABADMIN, protected: true, aces: reportSec.aces,
  sacl: [
    { sid: ALICE, type: 'success', rights: 'RD' },
    { sid: ALICE, type: 'failure', rights: 'WD,AD' },
    { sid: BOB, type: 'success', rights: 'WD,AD' }
  ]
};
const ev = (id: number, level: string, user: string, file: string, mask: string, extra = {}) => ({
  id, record: id, level, message: 'x',
  data: { SubjectUserName: user, ObjectName: 'C:\\WinLab-Audit\\' + file, AccessMask: mask, ...extra }
});
const base = {
  audit: [
    entry('read', 'alice', 'C:\\WinLab-Audit\\report.txt', true),
    entry('write', 'alice', 'C:\\WinLab-Audit\\report.txt', false),
    entry('get-acl-audit', 'labadmin', 'C:\\WinLab-Audit\\report.txt', true, { isElevated: true }),
    entry('auditpol-set', 'labadmin', 'File System', true, { isElevated: true, policy: 3 }),
    entry('read', 'alice', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3, events: [4656, 4663] }),
    entry('write', 'alice', 'C:\\WinLab-Audit\\report.txt', false, { policy: 3, events: [4656] }),
    entry('read', 'alice', 'C:\\WinLab-Audit\\quiet.txt', true, { policy: 3 }),
    entry('inspector', 'labadmin', 'open', true, { policy: 3 }),
    entry('write', 'bob', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3 }),
    entry('write', 'bob', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3, events: [4656, 4663] }),
    entry('read', 'bob', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3 }),
    entry('read', 'alice', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3 }),
    entry('get-acl', 'alice', 'C:\\WinLab-Audit\\report.txt', true, { policy: 3 }),
    entry('get-acl-audit', 'alice', 'C:\\WinLab-Audit\\report.txt', false, { policy: 3 }),
    entry('auditpol-set', 'labadmin', 'File System', true, { isElevated: true, policy: 0 }),
    entry('read', 'alice', 'C:\\WinLab-Audit\\report.txt', true),
    entry('write', 'alice', 'C:\\WinLab-Audit\\report.txt', false),
    entry('read', 'bob', 'C:\\WinLab-Audit\\report.txt', true),
    entry('write', 'bob', 'C:\\WinLab-Audit\\report.txt', true)
  ] as unknown[],
  users: [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB }, { name: 'labadmin', sid: LABADMIN }],
  events: [
    ev(4663, 'Audit Success', 'alice', 'report.txt', '0x1'),
    ev(4656, 'Audit Failure', 'alice', 'report.txt', '0x6'),
    ev(4670, 'Audit Success', 'labadmin', 'report.txt', '0x40000',
      { OldSd: 'O:xD:(A;;FA;;;BA)', NewSd: 'O:xD:(A;;FA;;;BA)(A;;0x80;;;alice)' }),
    ev(4663, 'Audit Success', 'alice', 'practice.txt', '0x1'),
    ev(4656, 'Audit Failure', 'alice', 'practice.txt', '0x6'),
    ev(4663, 'Audit Success', 'bob', 'practice.txt', '0x6')
  ],
  policy: 0,
  report: reportSec,
  quiet: { owner: LABADMIN, protected: true, aces: reportSec.aces, sacl: [] },
  practice: practiceSec
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_SACL_LAB);
  const world = new LabWorld({ id: 'sacl-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.sacl', snapshot);
  const t = WINDOWS_SACL_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('SaclLabCheck', () => {
  it('allow-vs-record passes with policy-off operations', async () => {
    const r = await checkMode('allow-vs-record', base);
    expect(r.passed, JSON.stringify(r.items)).toBe(true);
  });
  it('policy passes with matched events and quiet silence', async () => {
    const r = await checkMode('policy', base);
    expect(r.passed, JSON.stringify(r.items)).toBe(true);
  });
  it('subject-bits passes', async () => {
    const r = await checkMode('subject-bits', base);
    expect(r.passed, JSON.stringify(r.items)).toBe(true);
  });
  it('permission-change and investigate pass', async () => {
    for (const mode of ['permission-change', 'investigate', 'who-can-read', 'restore', 'read-events', 'sddl']) {
      const r = await checkMode(mode, base);
      expect(r.passed, mode + ' ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('audit-ace fails when alice ACE is failure-only', async () => {
    const r = await checkMode('audit-ace', base);
    expect(r.passed).toBe(false);
  });
  it('missing snapshot fails cleanly', async () => {
    const r = await checkMode('policy', { audit: undefined });
    expect(r.passed).toBe(false);
  });
});
