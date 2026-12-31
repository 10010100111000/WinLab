import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_LSA_LAB } from '../../labs/presets/windows-lsa';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const M = 'S-1-5-21-111-222-333';
const ALICE = `${M}-1003`;
const entry = (action: string, detail: string | null, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: 'labadmin', principalSid: `${M}-1002`, ...extra
});
const base = {
  audit: [
    entry('get-process', 'lsass.exe', true, { processes: [{ pid: 768, image: 'lsass.exe', user: 'SYSTEM', sessionId: 0 }] }),
    entry('get-process', 'powershell.exe', true, { processes: [{ pid: 4120, image: 'powershell.exe', user: 'labadmin', sessionId: 1 }] }),
    entry('get-ciminstance', "Win32_Process|Name='lsass.exe'", true),
    entry('secpol', 'open', true),
    entry('whoami', '/priv', true),
    entry('secedit-export', 'C:\\WinLab-LSA\\rights.inf', true),
    entry('whoami', '/user', true), entry('whoami', '/groups', true), entry('whoami', '/logonid', true),
    entry('lsa-inspector', 'open', true),
    entry('registry-packages', 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa', true),
    entry('lsa-logon', 'alice', true, { targetName: 'alice', targetSid: ALICE, tokenIssued: true,
      principalName: 'alice', principalSid: ALICE, logonSid: 'S-1-5-5-7-9',
      authenticationId: { highPart: 7, lowPart: 9 } }),
    entry('lsa-logon', 'alice', false, { targetName: 'alice', tokenIssued: false, code: 'INVALID_CREDENTIALS' }),
    entry('lsa-logon', 'alice', false, { targetName: 'alice', tokenIssued: false, code: 'UntrustedLocalGroups' }),
    entry('process-launch', 'missing.exe', false, { authenticationSucceeded: true }),
    entry('runas', 'alice', true, { targetName: 'alice', targetSid: ALICE, tokenIssued: true,
      principalName: 'alice', principalSid: ALICE, logonSid: 'S-1-5-5-7-10',
      authenticationId: { highPart: 7, lowPart: 10 },
      callerAuthenticationId: { highPart: 7, lowPart: 3 } }),
    entry('whoami', '/user', true, { principalName: 'alice', principalSid: ALICE }),
    entry('runas', 'alice', false, { targetName: 'alice', tokenIssued: false }),
    entry('get-service', 'seclogon|Running', true),
    entry('get-localuser', 'alice', true, { targetName: 'alice', targetSid: ALICE }),
    entry('get-localuser', 'bob', true, { targetName: 'bob', targetSid: `${M}-1004` }),
    entry('get-winevent', '4624,4625', true, { eventIds: [4624, 4625] }),
    entry('deviceguard-query', 'Win32_DeviceGuard', true),
    entry('msinfo32', 'Microsoft Windows 11 Pro', true)
  ] as unknown[],
  lsass: { pid: 768, image: 'lsass.exe', user: 'SYSTEM', sessionId: 0 },
  desktop: { principalName: 'labadmin', principalSid: `${M}-1002`,
    logonSid: 'S-1-5-5-7-3', authenticationId: { highPart: 7, lowPart: 3 } },
  users: [
    { name: 'labadmin', sid: `${M}-1002`, enabled: true },
    { name: 'alice', sid: ALICE, enabled: true },
    { name: 'bob', sid: `${M}-1004`, enabled: true }
  ],
  userRights: {
    SeInteractiveLogonRight: ['S-1-5-32-544', 'S-1-5-32-545'],
    SeDenyInteractiveLogonRight: [],
    SeServiceLogonRight: ['S-1-5-80-0']
  },
  registryConfig: { authenticationPackages: ['msv1_0'],
    securityPackages: ['kerberos', 'msv1_0'], notificationPackages: [], runAsPpl: 0 },
  runtimePackages: [{ name: 'Negotiate', source: 'simulated runtime registration' }],
  events: [
    { record: 10, id: 4624, data: { TargetUserName: 'alice', LogonType: '2',
      AuthenticationPackageName: 'Negotiate', TargetLogonId: '0xa' } },
    { record: 11, id: 4625, data: { TargetUserName: 'alice', LogonType: '2',
      AuthenticationPackageName: 'Negotiate', TargetLogonId: '0x0', Status: '0xC000006D' } },
    { record: 12, id: 4625, data: { TargetUserName: 'bob', LogonType: '2',
      AuthenticationPackageName: 'Negotiate', TargetLogonId: '0x0', Status: '0xC000006D' } }
  ],
  rightsInfPresent: true,
  rightsInf: 'SeInteractiveLogonRight = *S-1-5-32-544\nSeDenyInteractiveLogonRight =\nSeServiceLogonRight = *S-1-5-80-0\n',
  seclogon: { status: 'Running', startType: 'Manual' },
  protection: { lsaProtectionRunning: 'NotImplemented',
    credentialGuardConfigured: [0], credentialGuardRunning: [0],
    virtualizationBasedSecurityStatus: 0 }
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_LSA_LAB);
  const world = new LabWorld({ id: 'lsa-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.lsa', snapshot);
  const t = WINDOWS_LSA_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('LsaLabCheck', () => {
  it('process passes with lsass session 0', async () => {
    expect((await checkMode('process', base)).passed).toBe(true);
  });
  it('lsa-logon passes with success/failure/untrusted/launch split', async () => {
    expect((await checkMode('lsa-logon', base)).passed).toBe(true);
  });
  it('runas passes with independent session', async () => {
    expect((await checkMode('runas', base)).passed).toBe(true);
  });
  it('events passes with 4624/4625 fields', async () => {
    expect((await checkMode('events', base)).passed).toBe(true);
  });
  it('investigate fails while rights.inf remains', async () => {
    expect((await checkMode('investigate', base)).passed).toBe(false);
    expect((await checkMode('investigate', { ...base, rightsInfPresent: false })).passed).toBe(true);
  });
  it('passes rights/packages/protection on the completed snapshot', async () => {
    for (const mode of ['rights', 'token-session', 'packages', 'protection']) {
      const result = await checkMode(mode, structuredClone(base));
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });
  it('events fails when failure event fabricates a LogonId', async () => {
    const broken = { ...base, events: [base.events[0],
      { ...base.events[1], data: { ...base.events[1].data, TargetLogonId: '0xb' } }] };
    expect((await checkMode('events', broken)).passed).toBe(false);
  });
});
