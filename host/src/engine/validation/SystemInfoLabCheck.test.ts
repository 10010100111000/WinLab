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

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_SYSTEM_INFO_LAB);
  const world = new LabWorld({ id: 'system-info-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.systeminfo', snapshot);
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
      audit('get-ciminstance', 'Win32_OperatingSystem')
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

  it('report/review CSVs must match machine state', async () => {
    const snap = { ...base,
      audit: [audit('export-csv', 'C:\\Users\\labadmin\\winlab-system.csv'),
        audit('export-csv', 'C:\\Users\\labadmin\\winlab-review.csv'),
        audit('systeminfo', 'x'), audit('get-ciminstance', 'Win32_OperatingSystem'),
        audit('get-ciminstance', 'Win32_ComputerSystem'),
        audit('get-ciminstance', 'Win32_LogicalDisk|DriveType = 3'),
        audit('get-hotfix', 'all')],
      reportCsv: '"Computer","Product","Build","DomainJoined"\n"WS01","Windows 11 Pro","26100.1742","False"',
      reviewCsv: '"Computer","Build","TimeZone"\n"WS01","26100.1742","Pacific Standard Time"' };
    expect((await checkMode('report', snap)).passed).toBe(true);
    expect((await checkMode('review', snap)).passed).toBe(true);
    expect((await checkMode('report', { ...snap, reportCsv: '"WS01","26100.9999"' })).passed).toBe(false);
  });
});
