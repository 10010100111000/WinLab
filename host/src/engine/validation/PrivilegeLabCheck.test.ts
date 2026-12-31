import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_PRIVILEGES_LAB } from '../../labs/presets/windows-privileges';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const ADMIN_USER = 'S-1-5-21-111-222-333-1002';
const OPERATORS = 'S-1-5-21-111-222-333-1005';
const priv = (name: string, enabled: boolean, luid: number, attributes = enabled ? 3 : 0) =>
  ({ name, enabled, luid, attributes });
const entry = (name: string, sid: string, detail: string, extra: Record<string, unknown> = {}) => ({
  action: 'whoami', detail, ok: true, principalName: name, principalSid: sid,
  tokenSids: ['S-1-1-0', 'S-1-5-32-545', sid], denyOnlySids: [] as string[],
  integrityLevel: 'Medium', isElevated: false,
  privileges: [priv('SeChangeNotifyPrivilege', true, 23)], ...extra
});
const base = {
  audit: [] as unknown[],
  groups: [
    { name: 'WinLabOperators', sid: OPERATORS, members: ['alice'], memberSids: [ALICE] },
    { name: 'Backup Operators', sid: 'S-1-5-32-551', members: ['bob'], memberSids: [BOB] }
  ],
  users: [
    { name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB },
    { name: 'labadmin', sid: ADMIN_USER }
  ],
  userRights: {
    SeTimeZonePrivilege: ['S-1-5-32-544', 'S-1-5-19'],
    SeNetworkLogonRight: ['S-1-5-32-544', 'S-1-1-0']
  },
  readme: { aces: [{ sid: 'S-1-5-32-545', type: 'allow', rights: 'RX' }] },
  traverse: { aces: [{ sid: 'S-1-5-32-544', type: 'allow', rights: 'F' }] },
  note: { aces: [{ sid: 'S-1-5-32-545', type: 'allow', rights: 'R' }] },
  backupDemo: { aces: [{ sid: 'S-1-5-32-544', type: 'allow', rights: 'F' }] },
  rightsInfPresent: true, rightsInfHasTimeZone: true,
  demos: {} as Record<string, unknown>
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_PRIVILEGES_LAB);
  const world = new LabWorld({ id: 'privilege-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.privileges', snapshot);
  const t = WINDOWS_PRIVILEGES_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 14 privilege checks', () => {
  it('policy-token needs absent -> present -> absent token sequence', async () => {
    expect((await checkMode('policy-token', base)).passed).toBe(false);
    const withTz = { privileges: [
      priv('SeChangeNotifyPrivilege', true, 23),
      priv('SeTimeZonePrivilege', false, 34)] };
    const snap = { ...base, audit: [
      entry('alice', ALICE, '/priv'),
      entry('alice', ALICE, '/priv'),
      entry('alice', ALICE, '/priv', withTz),
      entry('alice', ALICE, '/priv', withTz),
      entry('alice', ALICE, '/priv')
    ] };
    expect((await checkMode('policy-token', snap)).passed).toBe(true);
  });

  it('backup needs intent-only access and bob membership', async () => {
    const snap = { ...base,
      audit: [entry('bob', BOB, '/priv', { privileges: [
        priv('SeChangeNotifyPrivilege', true, 23),
        priv('SeBackupPrivilege', false, 17)] })],
      demos: { backup: { held: true, normalDisabled: false, backupDisabled: false,
        normalEnabled: false, backupEnabled: true,
        restoreNormal: false, restoreIntent: true } } };
    expect((await checkMode('backup', snap)).passed).toBe(true);
    const normalAlsoAllowed = { ...snap, demos: { backup: {
      ...(snap.demos.backup), normalEnabled: true } } };
    expect((await checkMode('backup', normalAlsoAllowed)).passed).toBe(false);
  });

  it('traverse needs bypass without list right', async () => {
    const snap = { ...base, demos: { traverse: {
      listEnabled: false, readEnabled: true,
      readDisabled: false, readRestored: true } } };
    expect((await checkMode('traverse', snap)).passed).toBe(true);
    expect((await checkMode('traverse', base)).passed).toBe(false);
  });

  it('rights-source keeps logon rights out of tokens', async () => {
    const snap = { ...base, audit: [
      { ...entry('labadmin', ADMIN_USER, 'C:\\WinLab-Privileges\\rights.inf'),
        action: 'secedit-export', isElevated: true },
      entry('alice', ALICE, '/priv')
    ] };
    expect((await checkMode('rights-source', snap)).passed).toBe(true);
    const leaked = { ...snap, audit: [...snap.audit,
      entry('alice', ALICE, '/priv', { privileges: [
        priv('SeNetworkLogonRight', true, 0)] })] };
    expect((await checkMode('rights-source', leaked)).passed).toBe(false);
  });
});
