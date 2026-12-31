import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_DACL_LAB } from '../../labs/presets/windows-dacl';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const LABADMIN = 'S-1-5-21-111-222-333-1002';
const READERS = 'S-1-5-21-111-222-333-1005';
const entry = (action: string, name: string, detail: string, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: name,
  principalSid: name === 'alice' ? ALICE : name === 'bob' ? BOB : LABADMIN,
  tokenSids: [], denyOnlySids: [], isElevated: false, ...extra
});
const sec = (aces: unknown[]) =>
  ({ owner: 'S-1-5-32-544', group: 'S-1-5-32-544', protected: true, aces, sacl: [] });
const adminAces = [
  { sid: 'S-1-5-32-544', type: 'allow', rights: 'F' },
  { sid: 'S-1-5-18', type: 'allow', rights: 'F' }
];
const chk = (granted: boolean, grantedMask = 0, remaining = 0) =>
  ({ granted, grantedMask, remaining });
const base = {
  audit: [] as unknown[],
  users: [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB }, { name: 'labadmin', sid: LABADMIN }],
  groups: [{ name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] }],
  report: sec([...adminAces, { sid: READERS, type: 'allow', rights: 'R' }]),
  narrow: sec([...adminAces, { sid: ALICE, type: 'allow', rights: 'RD' }]),
  edit: sec([...adminAces, { sid: READERS, type: 'allow', rights: 'R' }]),
  handle: sec(adminAces),
  review: sec([
    { sid: BOB, type: 'deny', rights: 'WD' }, ...adminAces,
    { sid: READERS, type: 'allow', rights: 'R' }
  ]),
  demos: {} as Record<string, unknown>
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_DACL_LAB);
  const world = new LabWorld({ id: 'dacl-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.dacl', snapshot);
  const t = WINDOWS_DACL_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 16 DACL checks', () => {
  it('identity needs alice success and bob denial', async () => {
    expect((await checkMode('identity', base)).passed).toBe(false);
    const snap = { ...base, audit: [
      entry('read', 'alice', 'C:\\WinLab-DACL\\report.txt', true),
      entry('read', 'bob', 'C:\\WinLab-DACL\\report.txt', false)
    ] };
    expect((await checkMode('identity', snap)).passed).toBe(true);
  });

  it('order demo distinguishes deny-first from allow-first', async () => {
    const demos = { order: {
      orderA: { r1: chk(true), r2: chk(false), r3: chk(false) },
      orderB: { r1: chk(true), r2: chk(true), r3: chk(true) },
      reportCanonical: true } };
    const snap = { ...base, demos,
      audit: [entry('icacls-verify', 'labadmin', 'C:\\WinLab-DACL', true)] };
    expect((await checkMode('order', snap)).passed).toBe(true);
    const wrong = { ...snap, demos: { order: { ...demos.order,
      orderB: { r1: chk(true), r2: chk(true), r3: chk(false) } } } };
    expect((await checkMode('order', wrong)).passed).toBe(false);
  });

  it('edit requires deny-grant-deny sequence in order', async () => {
    const audit = [
      entry('read', 'bob', 'C:\\WinLab-DACL\\edit.txt', false),
      entry('read', 'bob', 'C:\\WinLab-DACL\\edit.txt', true),
      entry('read', 'alice', 'C:\\WinLab-DACL\\edit.txt', true),
      entry('read', 'bob', 'C:\\WinLab-DACL\\edit.txt', false)
    ];
    expect((await checkMode('edit', { ...base, audit })).passed).toBe(true);
    expect((await checkMode('edit', { ...base, audit: audit.slice(1) })).passed).toBe(false);
  });

  it('maximum-handle requires granted set without write bit and handle evidence', async () => {
    const demos = { maximum: { explicit: chk(false, 1, 2), maximum: chk(true, 1, 0) } };
    const audit = [
      entry('handle-open', 'alice', 'C:\\WinLab-DACL\\handle.txt', true),
      entry('handle-read', 'alice', 'C:\\WinLab-DACL\\handle.txt', true),
      entry('read', 'alice', 'C:\\WinLab-DACL\\handle.txt', false)
    ];
    expect((await checkMode('maximum-handle', { ...base, demos, audit })).passed).toBe(true);
    const bad = { maximum: { explicit: chk(false, 1, 2), maximum: chk(true, 3, 0) } };
    expect((await checkMode('maximum-handle', { ...base, demos: bad, audit })).passed).toBe(false);
  });
});
