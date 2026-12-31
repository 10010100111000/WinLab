import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_TOKEN_LAB } from '../../labs/presets/windows-token';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const ADMIN_USER = 'S-1-5-21-111-222-333-1002';
const READERS = 'S-1-5-21-111-222-333-1005';
const entry = (name: string, sid: string, detail: string, extra: Record<string, unknown> = {}) => ({
  action: 'whoami', detail, ok: true, principalName: name, principalSid: sid,
  tokenSids: ['S-1-1-0', 'S-1-5-32-545', sid], denyOnlySids: [],
  integrityLevel: 'Medium', isElevated: false, elevationType: 'Default',
  tokenId: 'token-1', ownerSid: sid, primaryGroupSid: 'S-1-5-32-545',
  defaultDacl: [{ sid: 'S-1-5-18', rights: 'F' }, { sid: 'S-1-5-32-544', rights: 'F' }],
  logonSid: 'S-1-5-5-0-1001', authenticationId: { lowPart: 1001, highPart: 0 },
  privileges: [{ name: 'SeChangeNotifyPrivilege', enabled: true }], ...extra
});
const base = {
  audit: [] as unknown[],
  groups: [{ name: 'WinLabReaders', sid: READERS, members: [] as string[] }],
  users: [
    { name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB },
    { name: 'labadmin', sid: ADMIN_USER }
  ],
  report: { owner: 'S-1-5-32-544', aces: [
    { sid: 'S-1-5-32-544', type: 'allow', rights: 'F' },
    { sid: READERS, type: 'allow', rights: 'RX' }] },
  clientReport: { aces: [{ sid: BOB, type: 'allow', rights: 'R' }] },
  impersonation: null as unknown, demoFilePresent: false
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_TOKEN_LAB);
  const world = new LabWorld({ id: 'token-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.token', snapshot);
  const t = WINDOWS_TOKEN_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 13 access token checks', () => {
  it('group-token needs old/new/removed token sequence', async () => {
    expect((await checkMode('group-token', base)).passed).toBe(false);
    const snap = { ...base, audit: [
      entry('alice', ALICE, '/groups'),
      entry('alice', ALICE, '/groups', { tokenSids: ['S-1-1-0', READERS, ALICE] }),
      entry('alice', ALICE, '/groups')
    ] };
    expect((await checkMode('group-token', snap)).passed).toBe(true);
  });

  it('deny-only needs filtered and elevated labadmin tokens', async () => {
    const snap = { ...base, audit: [
      entry('labadmin', ADMIN_USER, '/groups', {
        tokenSids: ['S-1-5-32-544', ADMIN_USER], denyOnlySids: ['S-1-5-32-544'] }),
      entry('labadmin', ADMIN_USER, '/groups', {
        tokenSids: ['S-1-5-32-544', ADMIN_USER],
        integrityLevel: 'High', isElevated: true, elevationType: 'Full' })
    ] };
    expect((await checkMode('deny-only', snap)).passed).toBe(true);
    expect((await checkMode('deny-only', base)).passed).toBe(false);
  });

  it('impersonation needs demo result and bob-only DACL', async () => {
    const snap = { ...base, impersonation: {
      processUser: 'alice', threadARead: true, threadBRead: false,
      afterRevertRead: false, identificationRefused: true } };
    expect((await checkMode('impersonation', snap)).passed).toBe(true);
    expect((await checkMode('impersonation', base)).passed).toBe(false);
  });

  it('privileges distinguishes present, adjusted and absent', async () => {
    const adj = (detail: string, ok: boolean) => ({
      ...entry('labadmin', ADMIN_USER, detail), action: 'adjust-privilege', ok });
    const snap = { ...base, audit: [
      adj('SeChangeNotifyPrivilege=disable:ok', true),
      adj('SeChangeNotifyPrivilege=enable:ok', true),
      adj('SeDebugPrivilege=enable:PrivilegeNotHeld', false),
      entry('labadmin', ADMIN_USER, '/priv', { isElevated: true,
        privileges: [{ name: 'SeDebugPrivilege', enabled: false }] })
    ] };
    expect((await checkMode('privileges', snap)).passed).toBe(true);
  });
});
