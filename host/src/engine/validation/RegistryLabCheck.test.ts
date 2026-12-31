import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_REGISTRY_LAB } from '../../labs/presets/windows-registry';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { RegistryEngine, type RegistryCaller } from '../objects/registry/RegistryEngine';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const caller = (sid: string): RegistryCaller => ({
  subject: { principalSid: sid, tokenSids: [sid, 'S-1-5-32-545', 'S-1-5-11'] },
  userSid: sid
});

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_REGISTRY_LAB);
  const world = new LabWorld({ id: 'registry-lab-check' });
  const machine = world.createMachine({
    id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01'
  });
  const reg = new RegistryEngine(machine);
  reg.initialize('windows-registry', { aliceSid: ALICE, bobSid: BOB });
  const queries: unknown[] = [];
  const publish = (answers: string | null = null, backup: string | null = null) => {
    machine.setVolatile('lab.query', { audit: queries });
    const children: Record<string, unknown> = {};
    if (answers != null) {
      children.labadmin = { type: 'dir', name: 'labadmin', children: {
        'lab08-answers.txt': { type: 'file', name: 'lab08-answers.txt', content: answers }
      } };
    }
    if (backup != null) {
      children.alice = { type: 'dir', name: 'alice', children: {
        appdata: { type: 'dir', name: 'AppData', children: {
          local: { type: 'dir', name: 'Local', children: {
            temp: { type: 'dir', name: 'Temp', children: {
              winlabregistry: { type: 'dir', name: 'WinLabRegistry', children: {
                'backup.reg': { type: 'file', name: 'backup.reg', content: backup }
              } }
            } }
          } }
        } }
      } };
    }
    if (Object.keys(children).length) {
      machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
        users: { type: 'dir', name: 'Users', children }
      } } } });
    }
  };
  publish();
  const query = (action: string, detail: string, sid = ALICE, ok = true) => {
    queries.push({ action, detail, ok, principalName: 'alice', principalSid: sid });
    publish();
  };
  const check = (mode: string) => {
    const t = WINDOWS_REGISTRY_LAB.tasks.find(x =>
      x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
    if (!t) throw new Error('no task for mode ' + mode);
    return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
  };
  return { reg, query, publish, check };
}

describe('Lab 08 registry checks', () => {
  it('observe/service-config/startup do not pass on preset state alone', async () => {
    const { check, query, publish } = setup();
    expect((await check('observe')).passed).toBe(false);
    expect((await check('service-config')).passed).toBe(false);
    expect((await check('startup')).passed).toBe(false);
    query('reg-query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion|CurrentBuild|/reg:64');
    expect((await check('observe')).passed).toBe(true);
    query('sc-qc', 'EventLog');
    query('reg-query', 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog|ImagePath|/reg:64');
    expect((await check('service-config')).passed).toBe(true);
    query('reg-query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|/reg:64');
    query('reg-query', 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|/reg:64');
    query('reg-query', 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|/reg:32');
    query('reg-query', 'HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample|ReportViewer|/reg:64');
    expect((await check('startup')).passed).toBe(false);
    publish('T8 ReportViewer 配置存在不证明已执行');
    expect((await check('startup')).passed).toBe(true);
  });

  it('enumerate requires create-then-delete sequences, empty key is not enough', async () => {
    const { reg, check, query } = setup();
    // Bypass from the audit: create an empty Client key only.
    reg.createKey('HKU\\' + ALICE + '\\Software\\WinLab\\Registry\\Client', caller(ALICE));
    query('reg-query', 'HKCU\\Software\\WinLab\\Registry|/s|/reg:64');
    query('reg-query', 'HKCU\\Software\\WinLab\\Registry|/s|/f Enabled /e|/reg:64');
    expect((await check('enumerate')).passed).toBe(false);
    reg.setValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry\\Client',
      'Enabled', 'REG_DWORD', 1, caller(ALICE));
    reg.deleteValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry\\Client',
      'Enabled', caller(ALICE));
    reg.setValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry',
      'Mode', 'REG_SZ', 'Test', caller(ALICE));
    reg.deleteValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry',
      'Mode', caller(ALICE));
    expect((await check('enumerate')).passed).toBe(true);
  });

  it('user-scope needs bob miss and HKU SID query', async () => {
    const { reg, check, query } = setup();
    reg.setValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry',
      'Theme', 'REG_SZ', 'Blue', caller(ALICE));
    reg.setValue('HKU\\' + BOB + '\\Software\\WinLab\\Registry',
      'Theme', 'REG_SZ', 'Green', caller(BOB));
    expect((await check('user-scope')).passed).toBe(false);
    query('reg-query', 'HKCU\\Software\\WinLab\\Registry|Theme|/reg:64', BOB, false);
    query('reg-query', 'HKU\\' + ALICE + '\\Software\\WinLab\\Registry|Theme|/reg:64', ALICE);
    expect((await check('user-scope')).passed).toBe(true);
  });

  it('review requires export -> Orange/Extra -> import with a real backup.reg', async () => {
    const { reg, check, query, publish } = setup();
    reg.setValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry',
      'Theme', 'REG_SZ', 'Blue', caller(ALICE));
    reg.setValue('HKU\\' + ALICE + '\\Software\\WinLab\\Registry',
      'Extra', 'REG_SZ', 'keep', caller(ALICE));
    expect(() => reg.setValue('HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory',
      'Count', 'REG_DWORD', 99, caller(ALICE))).toThrow();
    // Final state alone (manual Extra + denied Count) must not pass.
    expect((await check('review')).passed).toBe(false);
    query('reg-export',
      'HKCU\\Software\\WinLab\\Registry|C:\\Users\\alice\\AppData\\Local\\Temp\\WinLabRegistry\\backup.reg');
    query('reg-add', 'HKCU\\Software\\WinLab\\Registry|Theme=Orange');
    query('reg-add', 'HKCU\\Software\\WinLab\\Registry|Extra=keep');
    query('reg-import',
      'C:\\Users\\alice\\AppData\\Local\\Temp\\WinLabRegistry\\backup.reg');
    publish(null, 'Windows Registry Editor Version 5.00\n"Theme"="Blue"\n');
    expect((await check('review')).passed).toBe(true);
  });
});
