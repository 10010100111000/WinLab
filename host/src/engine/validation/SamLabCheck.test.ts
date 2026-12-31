import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SAM_LAB } from '../../labs/presets/windows-sam';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const M = 'S-1-5-21-111-222-333';
const STUDENT = `${M}-1005`;
const entry = (action: string, detail: string | null, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: 'labadmin', principalSid: `${M}-1002`,
  isElevated: true, ...extra
});
const user = (name: string, rid: number, enabled: boolean) => ({
  name, sid: `${M}-${rid}`, enabled, fullName: name, description: '',
  passwordLastSet: '2026-01-01T00:00:00.000Z', hasPassword: true
});
const base = {
  audit: [
    entry('lusrmgr', 'open', true),
    entry('get-localuser', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: true }),
    entry('get-localuser', 'MaintAdmin', true, { targetSid: `${M}-500`, targetEnabled: false }),
    entry('get-localuser', 'Guest', true, { targetSid: `${M}-501`, targetEnabled: false }),
    entry('get-localuser', 'MaintSvc', true, { targetSid: `${M}-1006`, targetEnabled: true }),
    entry('get-localuser', 'OldMaint', true, { targetSid: `${M}-1007`, targetEnabled: false }),
    entry('get-localuser', 'HelpDesk', true, { targetSid: `${M}-1008`, targetEnabled: true }),
    entry('get-localgroup', 'Administrators', true, { targetSid: 'S-1-5-32-544' }),
    entry('net-user', 'OldMaint', true, { targetSid: `${M}-1007`, targetEnabled: false }),
    entry('net-user', 'HelpDesk', true, { targetSid: `${M}-1008`, targetEnabled: true }),
    entry('net-user', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: true }),
    entry('registry-hive-denied', 'HKLM\\SAM', false, { isElevated: false }),
    entry('registry-hive-denied', 'HKLM\\SAM', false, { isElevated: true }),
    entry('hive-file-metadata', 'C:\\Windows\\System32\\config\\SAM', true),
    entry('get-localgroupmember', 'Administrators', true,
      { bySid: true, memberSids: [`${M}-500`, `${M}-1002`, `${M}-1008`] }),
    entry('sam-user.rename', 'SamStudent -> SamStudent2', true, { targetSid: STUDENT }),
    entry('sam-user.rename', 'SamStudent2 -> SamStudent', true, { targetSid: STUDENT }),
    entry('sam-inspector', 'open', true),
    entry('password-policy-reject', 'SamStudent', false),
    entry('sam-user.set-password', 'SamStudent', true, {
      targetSid: STUDENT,
      passwordLastSetBefore: '2026-01-01T00:00:00.000Z',
      passwordLastSetAfter: '2026-01-02T00:00:00.000Z'
    }),
    entry('sam-user.update', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: false }),
    entry('runas', 'SamStudent', false, { code: 'ACCOUNT_DISABLED' }),
    entry('sam-user.update', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: true }),
    entry('runas', 'SamStudent', true, { targetSid: STUDENT }),
    entry('whoami', '/user', true, { principalName: 'SamStudent', principalSid: STUDENT }),
    entry('sam-user.update', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: false }),
    entry('whoami', '/user', true, { principalName: 'SamStudent', principalSid: STUDENT }),
    entry('runas', 'SamStudent', false, { code: 'ACCOUNT_DISABLED' }),
    entry('sam-user.update', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: true }),
    entry('cim-computersystem', 'WS01', true, { partOfDomain: false }),
    entry('sam-user.set-password', 'SamStudent', true, {
      targetSid: STUDENT,
      passwordLastSetBefore: '2026-01-02T00:00:00.000Z',
      passwordLastSetAfter: '2026-01-03T00:00:00.000Z'
    }),
    entry('get-localuser', 'SamStudent', true, { targetSid: STUDENT, targetEnabled: true })
  ] as unknown[],
  users: [
    user('labadmin', 1002, true), user('alice', 1003, true), user('bob', 1004, true),
    user('SamStudent', 1005, true), user('MaintAdmin', 500, false),
    user('Guest', 501, false), user('MaintSvc', 1006, true),
    user('OldMaint', 1007, false), user('HelpDesk', 1008, true)
  ],
  groups: [
    { name: 'Administrators', sid: 'S-1-5-32-544',
      memberSids: [`${M}-500`, `${M}-1002`, `${M}-1008`] },
    { name: 'Users', sid: 'S-1-5-32-545',
      memberSids: [`${M}-1003`, `${M}-1004`, STUDENT, `${M}-1006`, `${M}-1007`, `${M}-1008`] }
  ]
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_SAM_LAB);
  const world = new LabWorld({ id: 'sam-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.sam', snapshot);
  const t = WINDOWS_SAM_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('SamLabCheck', () => {
  it('account-query passes with two interfaces', async () => {
    expect((await checkMode('account-query', base)).passed).toBe(true);
  });
  it('hive passes with denial + metadata', async () => {
    expect((await checkMode('hive', base)).passed).toBe(true);
  });
  it('disable-enable passes with ordered sequence', async () => {
    expect((await checkMode('disable-enable', base)).passed).toBe(true);
  });
  it('token-persistence passes with existing-token sequence', async () => {
    expect((await checkMode('token-persistence', base)).passed).toBe(true);
  });
  it('investigate passes for fixture accounts', async () => {
    expect((await checkMode('investigate', base)).passed).toBe(true);
  });
  it('passes every mode on the completed snapshot', async () => {
    for (const mode of ['account-query', 'hive', 'rid-rename', 'password',
      'disable-enable', 'token-persistence', 'boundary', 'investigate', 'restore']) {
      const result = await checkMode(mode, structuredClone(base));
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });
  it('investigate fails when only SamStudent was queried (history reuse)', async () => {
    const broken = structuredClone(base);
    broken.audit = broken.audit.filter((a: any) =>
      !['OldMaint', 'HelpDesk', 'MaintAdmin', 'MaintSvc'].includes(a.detail));
    expect((await checkMode('investigate', broken)).passed).toBe(false);
  });
  it('investigate fails when HelpDesk leaves Administrators', async () => {
    const broken = { ...base, groups: [
      { name: 'Administrators', sid: 'S-1-5-32-544', memberSids: [`${M}-500`, `${M}-1002`] },
      base.groups[1]
    ] };
    expect((await checkMode('investigate', broken)).passed).toBe(false);
  });
});
