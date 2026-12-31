import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SECURITY_DESCRIPTOR_LAB } from '../../labs/presets/windows-security-descriptor';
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
  tokenSids: [], isElevated: false, ...extra
});
const sec = (owner: string, aces: unknown[], extra = {}) =>
  ({ owner, group: 'S-1-5-32-544', protected: true, aces, sacl: [], ...extra });
const adminAces = [
  { sid: 'S-1-5-32-544', type: 'allow', rights: 'F' },
  { sid: 'S-1-5-18', type: 'allow', rights: 'F' }
];
const base = {
  audit: [] as unknown[],
  users: [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB }, { name: 'labadmin', sid: LABADMIN }],
  groups: [{ name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] }],
  report: sec(LABADMIN, [...adminAces, { sid: READERS, type: 'allow', rights: 'R' }]),
  private: sec(LABADMIN, adminAces),
  auditFile: sec(LABADMIN, [...adminAces, { sid: READERS, type: 'allow', rights: 'R' }],
    { sacl: [{ sid: READERS, type: 'success', rights: 'R' }] }),
  ownerTest: sec(ALICE, adminAces),
  inheritTest: sec(LABADMIN, [...adminAces, { sid: READERS, type: 'allow', rights: 'R' }]),
  events: [] as unknown[],
  demos: {} as Record<string, unknown>
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_SECURITY_DESCRIPTOR_LAB);
  const world = new LabWorld({ id: 'sd-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.sd', snapshot);
  const t = WINDOWS_SECURITY_DESCRIPTOR_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 15 security descriptor checks', () => {
  it('identity needs alice success and bob denial on the real DACL', async () => {
    expect((await checkMode('identity', base)).passed).toBe(false);
    const snap = { ...base, audit: [
      entry('read', 'alice', 'C:\\WinLab-SD\\report.txt', true),
      entry('read', 'bob', 'C:\\WinLab-SD\\report.txt', false)
    ] };
    expect((await checkMode('identity', snap)).passed).toBe(true);
  });

  it('three-states distinguishes absent, null and empty DACL', async () => {
    const snap = { ...base, demos: { virtual: { subject: BOB, objects: [
      { name: 'absent-dacl', daclPresent: false, daclPointer: 'absent', aceCount: null, readAllowed: true },
      { name: 'null-dacl', daclPresent: true, daclPointer: 'null', aceCount: null, readAllowed: true },
      { name: 'empty-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false }
    ] } } };
    expect((await checkMode('three-states', snap)).passed).toBe(true);
    const merged = { ...base, demos: { virtual: { subject: BOB, objects: [
      { name: 'absent-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false },
      { name: 'null-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false },
      { name: 'empty-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false }
    ] } } };
    expect((await checkMode('three-states', merged)).passed).toBe(false);
  });

  it('sacl needs 4663 plus denied-then-elevated audit query', async () => {
    const snap = { ...base,
      audit: [
        entry('read', 'alice', 'C:\\WinLab-SD\\audit.txt', true),
        entry('get-acl-audit', 'labadmin', 'C:\\WinLab-SD\\audit.txt', false),
        entry('get-acl-audit', 'labadmin', 'C:\\WinLab-SD\\audit.txt', true, { isElevated: true })
      ],
      events: [{ id: 4663, message: 'Object Name: C:\\WinLab-SD\\audit.txt' }] };
    expect((await checkMode('sacl', snap)).passed).toBe(true);
    expect((await checkMode('sacl', { ...snap, events: [] })).passed).toBe(false);
  });

  it('control needs protected explicit ACEs with the grant preserved', async () => {
    const snap = { ...base, audit: [
      entry('read', 'alice', 'C:\\WinLab-SD\\inherit-test.txt', true)] };
    expect((await checkMode('control', snap)).passed).toBe(true);
    const inherited = { ...snap, inheritTest: sec(LABADMIN,
      [...adminAces, { sid: READERS, type: 'allow', rights: 'R', inherited: true }],
      { protected: false }) };
    expect((await checkMode('control', inherited)).passed).toBe(false);
  });
});
