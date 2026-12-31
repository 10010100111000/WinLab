import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SYSTEM_INFO_LAB } from '../../labs/presets/windows-system-info';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const audit = (action: string, detail: string, extra: Record<string, unknown> = {}) => ({
  action, detail, ok: true, principalName: 'labadmin',
  principalSid: 'S-1-5-21-111-222-333-1002', elevated: false, ...extra
});
const base = {
  info: {
    computerName: 'WS01', workgroup: 'WORKGROUP', domain: null, partOfDomain: false,
    caption: 'Microsoft Windows 11 Pro', productName: 'Windows 11 Pro',
    editionId: 'Professional', displayVersion: '24H2', installationType: 'Client',
    version: '10.0.26100', buildNumber: '26100', ubr: 1742, fullBuild: '26100.1742',
    osArchitecture: '64-bit', productType: 1,
    manufacturer: 'Microsoft Corporation', model: 'Virtual Machine',
    processorName: 'Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz',
    cores: 4, logicalProcessors: 4, totalPhysicalMemory: 4294430720,
    biosVersion: 'Hyper-V UEFI Release v4.1', hypervisorPresent: true,
    installDate: '2026-01-01T00:00:00.000Z', lastBoot: '2026-01-02T00:00:00.000Z',
    timeZone: '(UTC-08:00) Pacific Time (US & Canada)', timeZoneId: 'Pacific Standard Time'
  },
  audit: [] as unknown[],
  currentVersion: {
    ProductName: { type: 'REG_SZ', data: 'Windows 11 Pro' },
    EditionID: { type: 'REG_SZ', data: 'Professional' },
    CurrentBuild: { type: 'REG_SZ', data: '26100' },
    UBR: { type: 'REG_DWORD', data: 1742 },
    InstallationType: { type: 'REG_SZ', data: 'Client' }
  },
  aliceSid: 'S-1-5-21-111-222-333-1003', labadminSid: 'S-1-5-21-111-222-333-1002',
  hotfixes: [{ kb: 'KB5044026', kind: 'Update' }, { kb: 'KB5044284', kind: 'Security Update' }],
  packages: [{ identity: 'Package_for_KB5044284~31bf3856ad364e35~amd64~~26100.1.0', state: 'Installed' }],
  reportCsv: null as string | null, reviewCsv: null as string | null,
  disk: { size: 68719476736, free: 40000000000 }
};

async function checkMode(mode: string, snapshot: Record<string, unknown>,
  answers: string | null = null) {
  const lab = buildLabRecordFromSpec(WINDOWS_SYSTEM_INFO_LAB);
  const world = new LabWorld({ id: 'system-info-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.systeminfo', snapshot);
  if (answers != null) {
    machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
      users: { type: 'dir', name: 'Users', children: {
        labadmin: { type: 'dir', name: 'labadmin', children: {
          'lab12-answers.txt': { type: 'file', name: 'lab12-answers.txt', content: answers }
        } }
      } }
    } } } });
  }
  const t = WINDOWS_SYSTEM_INFO_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 12 system information checks', () => {
  it('identity/version need real queries and registry consistency', async () => {
    expect((await checkMode('identity', base)).passed).toBe(false);
    const snap = { ...base, audit: [
      audit('hostname', 'WS01'), audit('whoami', '/user'),
      audit('get-ciminstance', 'Win32_ComputerSystem'),
      audit('systeminfo', 'Microsoft Windows 11 Pro'),
      audit('get-ciminstance', 'Win32_OperatingSystem'),
      audit('get-itemproperty', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion')
    ] };
    expect((await checkMode('identity', snap)).passed).toBe(true);
    expect((await checkMode('version', snap)).passed).toBe(true);
    const badUbr = { ...snap, currentVersion: { ...base.currentVersion, UBR: { type: 'REG_SZ', data: '1742' } } };
    expect((await checkMode('version', badUbr)).passed).toBe(false);
  });

  it('arch needs the SysWOW64 32-bit process observation', async () => {
    const snap = { ...base, audit: [
      audit('env-is64bit-os', 'True'), audit('env-is64bit-process', 'True')] };
    expect((await checkMode('arch', snap)).passed).toBe(false);
    snap.audit.push(audit('env-is64bit-process', 'False'));
    expect((await checkMode('arch', snap)).passed).toBe(true);
  });

  it('updates distinguish hotfix miss from elevated DISM packages', async () => {
    const snap = { ...base, audit: [
      audit('get-hotfix', 'all'),
      audit('get-hotfix', 'KB0000000', { ok: false }),
      audit('dism-get-packages', 'not-elevated', { ok: false })
    ] };
    expect((await checkMode('updates', snap)).passed).toBe(false);
    snap.audit.push(audit('dism-get-packages', 'elevated', { elevated: true }));
    expect((await checkMode('updates', snap)).passed).toBe(true);
  });

  it('report/review CSVs are parsed per field against machine state', async () => {
    const reportCsv = '"CollectedAt","Computer","Account","Product","Build","OS64Bit","Process64Bit","DomainJoined","LastBoot","Source"\n'
      + '"2027-01-01T00:00:00.0000000+08:00","WS01","ws01\\labadmin","Microsoft Windows 11 Pro","26100.1742","True","True","False","2027-01-01 00:00:00","CIM+Registry"';
    const reviewCsv = '"Computer","Account","Product","Build","DomainJoined","TimeZone","LastBoot","DiskFreeGB","HotFixCount"\n'
      + '"WS01","ws01\\bob","Microsoft Windows 11 Pro","26100.1742","False","Pacific Standard Time","2027-01-01 00:00:00","37.25","2"';
    const snap = { ...base,
      audit: [audit('export-csv', 'C:\\Users\\labadmin\\winlab-system.csv'),
        audit('systeminfo', 'x'), audit('get-ciminstance', 'Win32_OperatingSystem'),
        audit('get-hotfix', 'all'),
        audit('export-csv', 'C:\\Users\\bob\\winlab-review.csv')],
      reportCsv, reviewCsv };
    expect((await checkMode('report', snap)).passed).toBe(true);
    expect((await checkMode('review', snap,
      'T9 不适用 Windows 11 Pro 26100.1742')).passed).toBe(true);
    // A hand-written CSV with only the old four facts no longer passes.
    expect((await checkMode('report', { ...snap,
      reportCsv: '"Computer","Product","Build","DomainJoined"\n"WS01","Windows 11 Pro","26100.1742","False"' })).passed).toBe(false);
    // Wrong verdict / no verdict fails.
    expect((await checkMode('review', snap, 'T9 适用 26100.1742')).passed).toBe(false);
    expect((await checkMode('review', snap)).passed).toBe(false);
    // Cumulative queries from earlier tasks (before the report export)
    // do not count as fresh cross-validation.
    const stale = { ...snap, audit: [
      audit('systeminfo', 'x'), audit('get-ciminstance', 'Win32_OperatingSystem'),
      audit('get-hotfix', 'all'),
      audit('export-csv', 'C:\\Users\\labadmin\\winlab-system.csv'),
      audit('export-csv', 'C:\\Users\\bob\\winlab-review.csv')] };
    expect((await checkMode('review', stale,
      'T9 不适用 Windows 11 Pro 26100.1742')).passed).toBe(false);
  });

  it('hardware needs CIM queries, not msinfo32 alone', async () => {
    expect((await checkMode('hardware',
      { ...base, audit: [audit('msinfo32', 'x')] })).passed).toBe(false);
    expect((await checkMode('hardware', { ...base, audit: [
      audit('get-ciminstance', 'Win32_ComputerSystem'),
      audit('get-ciminstance', 'Win32_Processor'),
      audit('get-ciminstance', 'Win32_BIOS')] })).passed).toBe(true);
  });
});
