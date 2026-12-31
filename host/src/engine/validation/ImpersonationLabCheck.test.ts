import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_IMPERSONATION_LAB } from '../../labs/presets/windows-impersonation';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);
const M = 'S-1-5-21-111-222-333';
const ADMIN = `${M}-1002`, ALICE = `${M}-1003`, BOB = `${M}-1004`, DOC = `${M}-1005`;
const auth = (low: number) => ({ lowPart: low, highPart: 0 });
const entry = (action: string, detail: string | null, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: 'labadmin', principalSid: ADMIN, ...extra });
const req = (id: number, client: string, mode: string, ok: boolean, sid: string, extra = {}) => ({
  id, client, mode, level: 'Impersonation', authenticated: true, ok,
  effectiveName: client, effectiveSid: sid, processName: 'DocService', processSid: DOC,
  thread: 'A', reverted: true, handleClosed: true,
  stages: [
    { stage: 'waiting', processSid: DOC, effectiveSid: DOC },
    { stage: 'impersonating', processSid: DOC, effectiveSid: sid },
    { stage: 'reverted', processSid: DOC, effectiveSid: DOC }], ...extra });

const base = {
  audit: [
    entry('get-acl', 'C:\\WinLab-Impersonation\\report.txt', true),
    entry('whoami', '/user', true, { principalName: 'alice', principalSid: ALICE }),
    entry('whoami', '/user', true, { principalName: 'bob', principalSid: BOB }),
    entry('direct-read', 'C:\\WinLab-Impersonation\\report.txt', true, { principalName: 'alice', principalSid: ALICE }),
    entry('direct-read', 'C:\\WinLab-Impersonation\\report.txt', false, { principalName: 'bob', principalSid: BOB }),
    entry('get-ciminstance', 'Win32_Service|Name=\'WinLabDocService\'', true),
    entry('whoami', '/priv', true),
    entry('secpol', 'open', true),
    entry('privileges', 'DocService', true),
    entry('level-raise', 'Identification->Impersonation', false),
    entry('duplicate', 'alice', true),
    entry('request', 'alice:client', true, { requestId: 6 }),
    entry('request', 'bob:client', false, { requestId: 7 }),
    entry('get-winevent', '4656,4663', true, { eventIds: [4656, 4663] }),
    entry('close-requests', 'all', true)
  ] as unknown[],
  requests: [
    req(1, 'alice', 'service', true, DOC, { effectiveName: 'DocService' }),
    req(2, 'bob', 'service', true, DOC, { effectiveName: 'DocService' }),
    req(3, 'alice', 'client', true, ALICE),
    req(4, 'bob', 'client', false, BOB),
    req(5, 'alice', 'client', false, ALICE,
      { authenticated: false, code: 'UnauthenticatedClient' }),
    req(6, 'alice', 'client', true, ALICE,
      { authenticationId: auth(0x301), eventRecords: [1] }),
    req(7, 'bob', 'client', false, BOB,
      { authenticationId: auth(0x302), eventRecords: [2] }),
    req(8, 'alice', 'client', true, ALICE),
    req(9, 'bob', 'client', false, BOB),
    req(10, 'bob', 'client', false, ALICE,
      { effectiveName: 'alice', code: 'ResidualImpersonationBlocked', eventRecords: [] })
  ] as unknown[],
  users: [
    { name: 'labadmin', sid: ADMIN, enabled: true },
    { name: 'alice', sid: ALICE, enabled: true },
    { name: 'bob', sid: BOB, enabled: true },
    { name: 'DocService', sid: DOC, enabled: true }
  ],
  report: { owner: ADMIN, aces: [
      { sid: ALICE, type: 'allow', rights: 'R' },
      { sid: DOC, type: 'allow', rights: 'R' }],
    sacl: [
      { sid: ALICE, type: 'success', rights: 'RD' },
      { sid: BOB, type: 'failure', rights: 'RD' }] },
  service: { name: 'WinLabDocService', status: 'Running', startName: 'WS01\\DocService',
    processId: 4242, processUser: 'DocService',
    primaryToken: { principalName: 'DocService', principalSid: DOC, tokenType: 'Primary' } },
  threads: [
    { id: 'A', tid: 2401, token: null, effectiveName: 'DocService' },
    { id: 'B', tid: 2402, token: null, effectiveName: 'DocService' }
  ] as unknown[],
  levels: [
    { level: 'Anonymous', identifyOk: false, identifyName: null, localReadOk: false, remoteOk: false, requestId: 11 },
    { level: 'Identification', identifyOk: true, identifyName: 'alice', localReadOk: false, remoteOk: false, code: 'BadImpersonationLevel', requestId: 12 },
    { level: 'Impersonation', identifyOk: true, identifyName: 'alice', localReadOk: true, remoteOk: false, requestId: 13 },
    { level: 'Delegation', identifyOk: true, identifyName: 'alice', localReadOk: true, remoteOk: false, requestId: 14 }
  ],
  duplicate: {
    source: { principalSid: ALICE, authenticationId: auth(0x301), tokenIdLuid: auth(0xb101), tokenType: 'Impersonation' },
    copy: { principalSid: ALICE, authenticationId: auth(0x301), tokenIdLuid: auth(0xb102), tokenType: 'Impersonation' },
    queryOnlyDuplicateOk: false, raiseLevelOk: false, childProcessUser: 'DocService',
    childPid: 5150, childPrincipalSid: DOC, childTokenType: 'Primary' },
  privileges: {
    service: { SeImpersonatePrivilege: 'Enabled', SeAssignPrimaryTokenPrivilege: 'Absent' },
    assignment: { SeImpersonatePrivilege: ['S-1-5-32-544', 'S-1-5-6', 'S-1-5-19', 'S-1-5-20'],
      SeAssignPrimaryTokenPrivilege: ['S-1-5-32-544'] } },
  investigate: {
    a: { ok: true, reverted: true, requestId: 8 },
    b: { ok: false, reverted: true, requestId: 9 },
    c: { blocked: true, readAttempted: false, cleaned: true,
      requestId: 10, code: 'ResidualImpersonationBlocked' },
    handleAfterRevertRead: true, handleClosed: true },
  events: [
    { record: 1, id: 4663, data: { SubjectUserName: 'alice', SubjectLogonId: '0x301',
      ObjectName: 'C:\\WinLab-Impersonation\\report.txt',
      ProcessName: 'C:\\WinLab-Impersonation\\WinLabDocService.exe', AccessMask: '0x1' } },
    { record: 2, id: 4656, data: { SubjectUserName: 'bob', SubjectLogonId: '0x302',
      ObjectName: 'C:\\WinLab-Impersonation\\report.txt',
      ProcessName: 'C:\\WinLab-Impersonation\\WinLabDocService.exe', AccessMask: '0x1' } }
  ],
  auditPolicy: 3, openHandles: 0, requestsClosed: true, reportPresent: true
};

async function run(mode: string, snap: unknown) {
  const lab = buildLabRecordFromSpec(WINDOWS_IMPERSONATION_LAB);
  const world = new LabWorld({ id: 'impersonation-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.impersonation', snap);
  const task = WINDOWS_IMPERSONATION_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 24 impersonation checker', () => {
  it('passes every mode on the completed snapshot', async () => {
    for (const mode of ['service-vs-client', 'process-thread', 'lifecycle', 'levels',
      'privileges', 'duplicate', 'events', 'investigate', 'restore']) {
      const result = await run(mode, structuredClone(base));
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });
  it('rejects bob granted on the report and Identification reading', async () => {
    const bad = structuredClone(base);
    bad.report.aces.push({ sid: BOB, type: 'allow', rights: 'R' });
    expect((await run('service-vs-client', bad)).passed).toBe(false);
    const bad2 = structuredClone(base);
    bad2.levels[1].localReadOk = true;
    expect((await run('levels', bad2)).passed).toBe(false);
  });
  it('lifecycle fails on Task 1 requests alone (no fresh re-run)', async () => {
    const bad = structuredClone(base);
    bad.requests = bad.requests.filter((r: any) => r.id <= 5);
    expect((await run('lifecycle', bad)).passed).toBe(false);
  });
  it('events fails without fresh requests after the duplicate observer', async () => {
    const bad = structuredClone(base);
    bad.audit = bad.audit.filter((a: any) => a.action !== 'request');
    expect((await run('events', bad)).passed).toBe(false);
  });
  it('investigate fails when trace C was not really blocked', async () => {
    const bad = structuredClone(base);
    (bad.requests[9] as any).code = 'AccessDenied';
    expect((await run('investigate', bad)).passed).toBe(false);
  });
  it('rejects residual thread token on restore', async () => {
    const bad = structuredClone(base);
    (bad.threads[0] as any).token = { principalName: 'alice' };
    expect((await run('restore', bad)).passed).toBe(false);
  });
});
