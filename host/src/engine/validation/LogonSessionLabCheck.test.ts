import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_LOGON_SESSION_LAB } from '../../labs/presets/windows-logon-session';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const M = 'S-1-5-21-111-222-333';
const ALICE = `${M}-1003`, BOB = `${M}-1004`, ADMIN = `${M}-1002`;
const auth = (low: number) => ({ lowPart: low, highPart: 0 });
const entry = (action: string, detail: string | null, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: 'labadmin', principalSid: ADMIN, ...extra
});
const ctx = (name: string, sid: string, low: number, extra = {}) => ({
  id: `logon-${low}`, state: 'Active', userName: name, userSid: sid,
  logonType: 2, logonTypeName: 'Interactive',
  targetLogonId: '0x' + low.toString(16), authenticationId: auth(low),
  logonSid: `S-1-5-5-0-${low}`, sessionId: 1, processRefs: [], ...extra
});
const proc = (pid: number, title: string, low: number, tokenLow: number) => ({
  pid, ppid: 100, image: 'cmd.exe', title, user: 'alice', session: 1,
  token: { principalName: 'alice', principalSid: ALICE, tokenId: `token-${tokenLow}`,
    tokenIdLuid: auth(tokenLow), modifiedId: auth(tokenLow + 1000),
    authenticationId: auth(low), logonSid: `S-1-5-5-0-${low}`,
    tokenType: 'Primary', groupCount: 6, privilegeCount: 3,
    tokenSids: [ALICE, `S-1-5-5-0-${low}`], sessionId: 1 }
});
const ev = (record: number, id: number, name: string, low: number, extra = {}) => ({
  record, id, data: { TargetUserName: name, TargetLogonId: '0x' + low.toString(16), ...extra }
});

const base = {
  audit: [
    entry('whoami', '/user', true, { principalName: 'alice', principalSid: ALICE, authenticationId: auth(0x201) }),
    entry('whoami', '/logonid', true, { principalName: 'alice', principalSid: ALICE, authenticationId: auth(0x201) }),
    entry('whoami', '/user', true, { principalName: 'alice', principalSid: ALICE, authenticationId: auth(0x202) }),
    entry('whoami', '/logonid', true, { principalName: 'alice', principalSid: ALICE, authenticationId: auth(0x202) }),
    entry('whoami', '/user', true, { principalName: 'bob', principalSid: BOB, authenticationId: auth(0x203) }),
    entry('whoami', '/logonid', true, { principalName: 'bob', principalSid: BOB, authenticationId: auth(0x203) }),
    entry('token-inspector', 'open', true),
    entry('whoami', '/groups', true, { principalName: 'alice', principalSid: ALICE, authenticationId: auth(0x201) }),
    entry('session-inspector', 'open', true),
    entry('read', 'C:\\WinLab-Session\\UserScope.txt', true, { principalName: 'alice', authenticationId: auth(0x201) }),
    entry('read', 'C:\\WinLab-Session\\LogonScope.txt', true, { principalName: 'alice', authenticationId: auth(0x201) }),
    entry('read', 'C:\\WinLab-Session\\UserScope.txt', true, { principalName: 'alice', authenticationId: auth(0x202) }),
    entry('read', 'C:\\WinLab-Session\\LogonScope.txt', false, { principalName: 'alice', authenticationId: auth(0x202) }),
    entry('get-ciminstance', 'Win32_LogonSession', true),
    entry('get-cimassociatedinstance', 'Win32_LoggedOnUser', true, { logonId: 0x201 }),
    entry('query-user', 'quser', true),
    entry('query-session', 'query session', true),
    entry('get-process', 'powershell', true, { processes: [{ pid: 1001, image: 'powershell.exe', user: 'alice', sessionId: 1 }] }),
    entry('get-winevent', '4624,4634,4647', true, { eventIds: [4624, 4634, 4647] }),
    entry('whoami', '/user', true, { principalName: 'labadmin', authenticationId: auth(0x204) }),
    entry('whoami', '/logonid', true, { principalName: 'labadmin', authenticationId: auth(0x204) }),
    entry('klist', '(none)', true, { principalName: 'labadmin', authenticationId: auth(0x204) })
  ] as unknown[],
  contexts: [
    ctx('labadmin', ADMIN, 0x200, { id: 'desktop' }),
    ctx('alice', ALICE, 0x201),
    ctx('alice', ALICE, 0x202, { state: 'Ended' }),
    ctx('bob', BOB, 0x203, { state: 'Ended', userInitiatedLogoff: true }),
    ctx('labadmin', ADMIN, 0x204, { logonType: 9, logonTypeName: 'NewCredentials', outboundUserName: 'alice' })
  ],
  processes: [
    proc(1001, 'SessionChildA', 0x201, 0xb001),
    proc(1002, 'SessionChildB', 0x201, 0xb001),
    proc(1003, 'SessionAliceIndependent', 0x202, 0xb002)
  ],
  events: [
    ev(1, 4624, 'alice', 0x201, { LogonType: '2' }),
    ev(2, 4624, 'alice', 0x202, { LogonType: '2' }),
    ev(3, 4634, 'alice', 0x202, { LogonType: '2' }),
    ev(4, 4624, 'bob', 0x203, { LogonType: '2' }),
    ev(5, 4647, 'bob', 0x203),
    ev(6, 4634, 'bob', 0x203, { LogonType: '2' })
  ],
  originalAliceAuth: auth(0x201),
  users: [
    { name: 'labadmin', sid: ADMIN, enabled: true },
    { name: 'alice', sid: ALICE, enabled: true },
    { name: 'bob', sid: BOB, enabled: true }
  ],
  auditPolicy: { logon: 3, logoff: 1 },
  userScope: { aces: [{ sid: ALICE, type: 'allow', rights: 'Read' }] },
  logonScope: { aces: [{ sid: 'S-1-5-5-0-513', type: 'allow', rights: 'Read' }] },
  sessionDirPresent: true
};

async function run(mode: string, snap: unknown) {
  const lab = buildLabRecordFromSpec(WINDOWS_LOGON_SESSION_LAB);
  const world = new LabWorld({ id: 'logon-session-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.logonSession', snap);
  const task = WINDOWS_LOGON_SESSION_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 23 logon session checker', () => {
  it('passes every mode on the completed snapshot', async () => {
    const live = structuredClone(base);
    // multiple-logons needs the original window + independent still live.
    (live.contexts[2] as { state: string }).state = 'Active';
    live.processes.push(proc(1000, 'SessionAlice', 0x201, 0xb001));
    for (const mode of ['multiple-logons', 'token-statistics', 'logon-sid-scope',
      'enumerate', 'terminal-vs-logon']) {
      const result = await run(mode, live);
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
    for (const mode of ['lifecycle', 'events', 'netonly-cache', 'investigate']) {
      const result = await run(mode, base);
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
    const restored = structuredClone(base);
    (restored.contexts[1] as { state: string }).state = 'Ended';
    (restored.contexts[4] as { state: string }).state = 'Ended';
    restored.processes = [];
    restored.sessionDirPresent = false;
    restored.auditPolicy.logoff = 0;
    const result = await run('restore', restored);
    expect(result.passed, JSON.stringify(result.items)).toBe(true);
  });

  it('rejects LogonScope granted to the user SID and fabricated 4647 LogonType', async () => {
    const bad = structuredClone(base);
    bad.logonScope.aces.push({ sid: ALICE, type: 'allow', rights: 'Read' });
    expect((await run('logon-sid-scope', bad)).passed).toBe(false);
    const bad2 = structuredClone(base);
    (bad2.events[4].data as Record<string, string>).LogonType = '2';
    expect((await run('events', bad2)).passed).toBe(false);
  });

  it('rejects restore with live contexts or audit still on', async () => {
    expect((await run('restore', base)).passed).toBe(false);
  });
});
