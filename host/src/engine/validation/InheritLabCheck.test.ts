import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_INHERITANCE_LAB } from '../../labs/presets/windows-inheritance';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const LABADMIN = 'S-1-5-21-111-222-333-1002';
const READERS = 'S-1-5-21-111-222-333-1010';
const EDITORS = 'S-1-5-21-111-222-333-1011';
const entry = (action: string, name: string, detail: string, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: name,
  principalSid: name === 'alice' ? ALICE : name === 'bob' ? BOB : LABADMIN,
  isElevated: false, policy: 1, events: [] as number[], ...extra
});
const ace = (sid: string, rights: string, flags = {}) =>
  ({ sid, type: 'allow', rights, oi: false, ci: false, io: false, np: false, inherited: false, ...flags });
const sec = (aces: unknown[], prot = false, extra = {}) =>
  ({ owner: LABADMIN, protected: prot, aces, saclProtected: false, sacl: [], ...extra });
const B = 'c:\\winlab-inherit';
const tree: Record<string, unknown> = {
  [`${B}\\department`]: sec([ace(READERS, 'RX', { oi: true, ci: true }),
    ace(EDITORS, 'RX', { oi: true, ci: true })], true),
  [`${B}\\department\\reports`]: sec([ace(READERS, 'RX', { oi: true, ci: true, inherited: true }),
    ace(EDITORS, 'M'), ace(EDITORS, 'RX', { oi: true, ci: true, inherited: true })]),
  [`${B}\\department\\reports\\january.txt`]: sec([ace(READERS, 'RX', { inherited: true })]),
  [`${B}\\department\\privateconvert`]: sec([ace(READERS, 'RX', { oi: true, ci: true })], true),
  [`${B}\\department\\privateremove`]: sec([], true),
  [`${B}\\destination\\sample-copy.txt`]: sec([ace(EDITORS, 'RX', { inherited: true })]),
  [`${B}\\destination\\sample-move.txt`]: sec([ace(READERS, 'R')], true),
  'd:\\destination\\sample-cross.txt': sec([ace(EDITORS, 'RX', { inherited: true })])
};
// Flags matrix spots: root, direct, Sub, deep.txt, Deep
const matrix: Record<string, boolean[]> = {
  both: [true, true, true, true, true],
  folderonly: [false, false, true, false, true],
  fileonly: [false, true, false, true, false],
  childrenonly: [false, true, true, true, true],
  onelevel: [true, true, true, false, false]
};
const spots = ['', '\\direct.txt', '\\sub', '\\sub\\deep.txt', '\\sub\\deep'];
for (const [name, expected] of Object.entries(matrix))
  spots.forEach((spot, i) => {
    const aces = expected[i] ? [ace(READERS, 'RX', { inherited: i > 0 })] : [];
    if (name === 'fileonly' && spot === '\\sub')
      aces.push(ace(READERS, 'RX', { oi: true, io: true, inherited: true }));
    tree[`${B}\\flags\\${name}${spot}`] = sec(aces, spot === '');
  });

const base = {
  audit: [
    entry('read', 'alice', 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt', true),
    entry('get-acl', 'labadmin', 'C:\\WinLab-Inherit\\Department', true, { isElevated: true }),
    entry('read', 'bob', 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt', false),
    entry('read', 'alice', 'C:\\WinLab-Inherit\\Department\\PrivateConvert\\test.txt', true),
    entry('read', 'alice', 'C:\\WinLab-Inherit\\Department\\PrivateRemove\\test.txt', false),
    entry('copy', 'labadmin', 'C:\\WinLab-Inherit\\Source\\sample-copy.txt -> C:\\WinLab-Inherit\\Destination\\sample-copy.txt', true, { sameVolume: true }),
    entry('move', 'labadmin', 'C:\\WinLab-Inherit\\Source\\sample-move.txt -> C:\\WinLab-Inherit\\Destination\\sample-move.txt', true, { sameVolume: true }),
    entry('move', 'labadmin', 'C:\\WinLab-Inherit\\Source\\sample-cross.txt -> D:\\Destination\\sample-cross.txt', true, { sameVolume: false }),
    entry('read', 'alice', 'C:\\WinLab-Inherit\\Destination\\sample-copy.txt', false),
    entry('read', 'alice', 'C:\\WinLab-Inherit\\Destination\\sample-move.txt', true),
    entry('read', 'bob', 'C:\\WinLab-Inherit\\Destination\\sample-copy.txt', true)
  ] as unknown[],
  users: [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB }, { name: 'labadmin', sid: LABADMIN }],
  groups: [
    { name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] },
    { name: 'WinLabEditors', sid: EDITORS, memberSids: [BOB] }
  ],
  tree, events: [], demos: {}, policy: 1
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_INHERITANCE_LAB);
  const world = new LabWorld({ id: 'inherit-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.inherit', snapshot);
  const t = WINDOWS_INHERITANCE_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('InheritLabCheck', () => {
  it('source passes with explicit parent rule and inherited copies', async () => {
    expect((await checkMode('source', base)).passed).toBe(true);
  });
  it('flags matrix passes for all five cases', async () => {
    expect((await checkMode('flags', base)).passed).toBe(true);
  });
  it('convert-remove distinguishes converted from removed', async () => {
    expect((await checkMode('convert-remove', base)).passed).toBe(true);
  });
  it('copy-move distinguishes copy, same-volume and cross-volume', async () => {
    expect((await checkMode('copy-move', base)).passed).toBe(true);
  });
  it('flags fails when a case rule was never granted', async () => {
    const broken = { ...base, tree: { ...tree, [`${B}\\flags\\both\\sub\\deep.txt`]: sec([]) } };
    expect((await checkMode('flags', broken)).passed).toBe(false);
  });
});
