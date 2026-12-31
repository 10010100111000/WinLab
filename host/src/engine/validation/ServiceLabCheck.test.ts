import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SERVICES_LAB } from '../../labs/presets/windows-services';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const LABADMIN = 'S-1-5-21-111-222-333-1002';
const ADMINS = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';
const aliceCaller = { principalSid: ALICE, tokenSids: [ALICE, USERS] };
const adminCaller = { principalSid: LABADMIN, tokenSids: [LABADMIN, ADMINS, USERS] };
const filteredCaller = {
  principalSid: LABADMIN, tokenSids: [LABADMIN, ADMINS, USERS], denyOnlySids: [ADMINS]
};

async function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_SERVICES_LAB);
  const world = new LabWorld({ id: 'service-lab-check' });
  const machine = world.createMachine({
    id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01'
  });
  const svc = machine.services;
  svc.register({
    name: 'EventLog', displayName: 'Windows Event Log', description: '',
    defaultStartupType: 'auto', logonAccount: 'Local Service',
    binaryPath: 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p',
    serviceType: 'share'
  });
  svc.register({
    name: 'WinLabDemo', displayName: 'WinLab Demo', description: '',
    defaultStartupType: 'manual', logonAccount: 'Local Service',
    binaryPath: 'C:\\WinLab\\Service\\WinLabDemo.exe', serviceType: 'own'
  });
  svc.register({
    name: 'WinLabReport', displayName: 'WinLab Report', description: '',
    defaultStartupType: 'manual', logonAccount: 'Network Service',
    binaryPath: 'C:\\WinLab\\Service\\WinLabReport.exe', serviceType: 'own',
    dependsOn: ['EventLog']
  });
  for (const name of ['WinLabHostA', 'WinLabHostB']) {
    svc.register({
      name, displayName: name, description: '', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k WinLabShared',
      serviceType: 'share'
    });
  }
  await svc.start('EventLog');
  await svc.start('WinLabReport');
  await svc.start('WinLabHostA');
  await svc.start('WinLabHostB');
  const queries: unknown[] = [];
  const publish = (answers: string | null = null) => {
    machine.setVolatile('lab.query', { audit: queries });
    machine.setVolatile('lab.services', {
      registry: { WinLabDemo: {
        ImagePath: 'C:\\WinLab\\Service\\WinLabDemo.exe',
        ObjectName: 'NT AUTHORITY\\LocalService', Start: 3
      } },
      fileAcl: { owner: ADMINS, aces: [{ sid: USERS, type: 'allow', rights: 'RX' }] },
      pids: { WinLabHostA: 4242, WinLabHostB: 4242, WinLabDemo: 4243, WinLabReport: 4244 },
      aliceSid: ALICE, labadminSid: LABADMIN
    });
    if (answers != null) {
      machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
        users: { type: 'dir', name: 'Users', children: {
          labadmin: { type: 'dir', name: 'labadmin', children: {
            'lab07-answers.txt': { type: 'file', name: 'lab07-answers.txt', content: answers }
          } }
        } }
      } } } });
    }
  };
  publish();
  const query = (action: string, detail: string, sid = LABADMIN) => {
    queries.push({ action, detail, ok: true, principalName: 'labadmin', principalSid: sid });
    publish();
  };
  const check = (mode: string) => {
    const t = WINDOWS_SERVICES_LAB.tasks.find(x =>
      x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
    if (!t) throw new Error('no task for mode ' + mode);
    return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
  };
  return { machine, svc, query, publish, check };
}

describe('Lab 07 service checks', () => {
  it('observation tasks do not pass on preset state alone', async () => {
    const { check, query } = await setup();
    expect((await check('scm-observe')).passed).toBe(false);
    expect((await check('enumerate')).passed).toBe(false);
    expect((await check('config-storage')).passed).toBe(false);
    query('sc-query', 'EventLog');
    expect((await check('scm-observe')).passed).toBe(true);
    query('sc-query', 'query type= service state= all');
    expect((await check('enumerate')).passed).toBe(false);
    query('get-service', 'WinLabDemo');
    expect((await check('enumerate')).passed).toBe(true);
    query('sc-qc', 'WinLabDemo');
    query('reg-query', 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo|/reg:64');
    expect((await check('config-storage')).passed).toBe(true);
  });

  it('startup-vs-state requires the Automatic -> Disabled -> 1058 -> Manual sequence', async () => {
    const { svc, check } = await setup();
    // Shortcut: Disabled -> 1058 -> Manual -> start must fail.
    svc.setStartupType('WinLabDemo', 'disabled', { caller: adminCaller });
    await expect(svc.start('WinLabDemo', { caller: adminCaller })).rejects.toMatchObject({ code: 1058 });
    svc.setStartupType('WinLabDemo', 'manual', { caller: adminCaller });
    await svc.start('WinLabDemo', { caller: adminCaller });
    expect((await check('startup-vs-state')).passed).toBe(false);
    // Full sequence passes.
    await svc.stop('WinLabDemo', { caller: adminCaller });
    svc.setStartupType('WinLabDemo', 'auto', { caller: adminCaller });
    svc.setStartupType('WinLabDemo', 'disabled', { caller: adminCaller });
    await expect(svc.start('WinLabDemo', { caller: adminCaller })).rejects.toMatchObject({ code: 1058 });
    svc.setStartupType('WinLabDemo', 'manual', { caller: adminCaller });
    await svc.start('WinLabDemo', { caller: adminCaller });
    expect((await check('startup-vs-state')).passed).toBe(true);
  });

  it('service-dacl denial must be alice, then admin stop/start restores', async () => {
    const { svc, check, query } = await setup();
    await svc.start('WinLabDemo', { caller: adminCaller });
    // A filtered admin token being denied does not prove alice.
    await expect(svc.stop('WinLabDemo', { caller: filteredCaller }))
      .rejects.toMatchObject({ code: 5 });
    query('sc-sdshow', 'WinLabDemo', ALICE);
    query('icacls', 'C:\\WinLab\\Service\\WinLabDemo.exe', ALICE);
    expect((await check('service-dacl')).passed).toBe(false);
    await expect(svc.stop('WinLabDemo', { caller: aliceCaller }))
      .rejects.toMatchObject({ code: 5 });
    // Still running: admin stop/start sequence not yet done.
    expect((await check('service-dacl')).passed).toBe(false);
    await svc.stop('WinLabDemo', { caller: adminCaller });
    await svc.start('WinLabDemo', { caller: adminCaller });
    expect((await check('service-dacl')).passed).toBe(true);
  });

  it('review investigation needs queries plus a record matching live state', async () => {
    const { svc, check, query, publish } = await setup();
    await svc.start('WinLabDemo', { caller: adminCaller });
    expect((await check('review-investigation')).passed).toBe(false);
    query('get-ciminstance', "Win32_Service|Name='WinLabReport'");
    query('sc-sdshow', 'WinLabReport');
    query('icacls', 'C:\\WinLab\\Service\\WinLabReport.exe');
    expect((await check('review-investigation')).passed).toBe(false);
    publish('T9 Running Manual Network Service C:\\WinLab\\Service\\WinLabReport.exe');
    expect((await check('review-investigation')).passed).toBe(true);
  });
});
