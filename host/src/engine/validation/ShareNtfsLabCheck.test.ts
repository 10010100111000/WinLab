import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SHARE_NTFS_LAB } from '../../labs/presets/windows-share-ntfs';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);
const M = 'S-1-5-21-111-222-333';
const ADMIN = `${M}-1002`, ALICE = `${M}-1003`, BOB = `${M}-1004`;
const READERS = `${M}-1101`, EDITORS = `${M}-1102`;
let seq = 0;
const entry = (action: string, detail: string | null, ok = true, extra = {}) => ({
  id: ++seq, action, detail, ok, principalName: 'labadmin', ...extra });
const access = (share: string | null, path: string, right: string, ok: boolean,
  layer: string, identityName: string) => ({
  id: ++seq, share, path, right, ok, layer, identityName, shareRight: 'Change' });
const UNC = '\\\\SERVER01\\Reports';

const base = () => {
  seq = 0;
  return {
    audit: [
      entry('smb-connect', 'Reports', true, { targetName: 'alice' }),
      entry('smb-connect', 'Reports', true, { targetName: 'bob' }),
      entry('get-smb-session', 'Get-SmbSession', true,
        { sessions: [{ sessionId: '0x1001', clientUserName: 'alice' }] }),
      entry('get-smb-share', '*'),
      entry('get-smb-share-access', 'Reports'),
      entry('get-acl', 'C:\\WinLab\\ShareLab\\Reports'),
      entry('get-acl', 'C:\\WinLab\\ShareLab\\Reports\\draft.txt'),
      entry('revoke-smbshareaccess', 'Reports'),
      entry('grant-smbshareaccess', 'Reports'),
      entry('group-member-add', 'ReportEditors:bob'),
      entry('group-member-remove', 'ReportEditors:bob'),
      entry('handle-open', UNC + '\\notice.txt'),
      entry('get-smb-open-file', 'Get-SmbOpenFile'),
      entry('handle-read', UNC + '\\notice.txt'),
      entry('handle-close', UNC + '\\notice.txt'),
      entry('smb-connect', 'IPC$', true, { targetName: 'bob' }),
      entry('smb-connect', 'C$', false, { targetName: 'bob' }),
      entry('get-winevent', '5140,5145,4656,4663', true,
        { eventIds: [5140, 5145, 4656, 4663] }),
      entry('case-probe', 'CaseA,CaseB,CaseC'),
      entry('restore-baseline', 'shares')
    ],
    accesses: [
      access('Reports', UNC + '\\notice.txt', 'read', true, 'both', 'alice'),
      access('Reports', UNC + '\\alice-temp.txt', 'write', true, 'both', 'alice'),
      access('Reports', UNC + '\\notice.txt', 'read', true, 'both', 'bob'),
      access('Reports', UNC + '\\bob-temp.txt', 'write', false, 'share', 'bob'),
      access('Reports', UNC + '\\b.txt', 'write', false, 'share', 'alice'),
      access('Reports', UNC + '\\c.txt', 'write', false, 'ntfs', 'alice'),
      access(null, 'C:\\WinLab\\ShareLab\\Reports\\local-test.txt', 'write', true, 'local', 'alice'),
      access('Reports', UNC + '\\remote-test.txt', 'write', false, 'share', 'alice'),
      access('Reports', UNC + '\\bob-old.txt', 'write', false, 'share', 'bob'),
      access('Reports', UNC + '\\bob-new.txt', 'write', true, 'both', 'bob'),
      access('Reports', UNC + '\\DeleteDemo\\ByFile\\delete-by-file.txt', 'delete', true, 'both', 'alice'),
      access('Reports', UNC + '\\DeleteDemo\\ByParent\\delete-by-parent.txt', 'delete', true, 'both', 'alice'),
      access('CaseA', '\\\\SERVER01\\CaseA\\probe.txt', 'write', false, 'share', 'alice'),
      access('CaseB', '\\\\SERVER01\\CaseB\\target.txt', 'write', false, 'ntfs', 'alice'),
      access('CaseC', '\\\\SERVER01\\CaseC\\restricted.txt', 'write', false, 'ntfs', 'alice')
    ],
    shares: [
      { name: 'Reports', path: 'C:\\WinLab\\ShareLab\\Reports', special: false, access: [
        { account: 'SERVER01\\ReportReaders', right: 'Read', type: 'Allow' },
        { account: 'SERVER01\\ReportEditors', right: 'Change', type: 'Allow' },
        { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] },
      { name: 'C$', path: 'C:\\', special: true, access: [] },
      { name: 'ADMIN$', path: 'C:\\Windows', special: true, access: [] },
      { name: 'IPC$', path: '', special: true, access: [] }
    ],
    ntfs: {
      reports: { protected: true, aces: [
        { sid: READERS, type: 'allow', rights: 'RX' },
        { sid: EDITORS, type: 'allow', rights: 'M' }] },
      draft: { protected: true, aces: [
        { sid: READERS, type: 'allow', rights: 'R', inherited: false }] }
    },
    present: { reports: true, draft: true },
    users: [
      { name: 'labadmin', sid: ADMIN, enabled: true },
      { name: 'alice', sid: ALICE, enabled: true },
      { name: 'bob', sid: BOB, enabled: true }
    ],
    groups: [
      { name: 'ReportReaders', sid: READERS, memberSids: [ALICE, BOB] },
      { name: 'ReportEditors', sid: EDITORS, memberSids: [ALICE] }
    ],
    sessions: [], openFiles: [],
    events: [
      { record: 1, id: 5145, data: { SubjectUserName: 'bob', ShareName: '\\\\*\\Reports',
        RelativeTargetName: 'bob-temp.txt', AccessMask: '0x2' } },
      { record: 2, id: 4663, data: { SubjectUserName: 'alice',
        ObjectName: 'C:\\WinLab\\ShareLab\\Reports\\notice.txt', AccessMask: '0x1' } }
    ],
    auditPolicy: { fileShare: 3, detailedFileShare: 3, fileSystem: 3 }
  };
};

async function run(mode: string, snap: unknown) {
  const lab = buildLabRecordFromSpec(WINDOWS_SHARE_NTFS_LAB);
  const world = new LabWorld({ id: 'share-ntfs-lab-check' });
  const machine = world.createMachine({ id: 'server-01', kind: 'windows-server',
    osProfileId: 'windows-server-2025', computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.shareNtfs', snap);
  const task = WINDOWS_SHARE_NTFS_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}
const modes = WINDOWS_SHARE_NTFS_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 27 share/NTFS checker', () => {
  it('has 10 tasks', () => { expect(modes).toHaveLength(10); });
  it('full operation evidence passes every mode', async () => {
    for (const mode of modes) {
      const r = await run(mode, base());
      expect(r.passed, mode + ': ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('no snapshot passes nothing', async () => {
    for (const mode of modes) expect((await run(mode, null)).passed).toBe(false);
  });
  it('seeded descriptors alone (no accesses) do not pass two-layer', async () => {
    const snap = base();
    snap.accesses = [];
    expect((await run('two-layer', snap)).passed).toBe(false);
    expect((await run('connect-vs-permission', snap)).passed).toBe(false);
  });
  it('share-layer denial alone does not prove the NTFS layer', async () => {
    const snap = base();
    snap.accesses = snap.accesses.filter(a => a.layer !== 'ntfs');
    expect((await run('two-layer', snap)).passed).toBe(false);
  });
});
