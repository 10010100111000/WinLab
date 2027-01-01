import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_RPC_LAB } from '../../labs/presets/windows-rpc';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);
const TEACHING = '9f1e0001-1234-4567-89ab-0123456789ab';
const SVCCTL = '367abb81-9844-35f1-ad32-98f038001003';
const EPM = 'e1af8308-5d1f-11c9-91a4-08002b14a0fa';
let seq = 0;
const entry = (action: string, detail: string | null, ok = true, extra = {}) => ({
  id: ++seq, action, detail, ok, principalName: 'labadmin', ...extra });
const call = (uuid: string, operation: string, ok: boolean, extra = {}) => ({
  id: ++seq, target: 'SERVER01', uuid, version: '1.0', protocol: 'ncacn_ip_tcp',
  operation, caller: 'labadmin', authLevel: 'PacketIntegrity',
  stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'ok', authn: 'ok', authz: 'ok', dispatch: 'ok' },
  ok, code: ok ? 0 : 1722, endpoint: '51042', scenario: null, ...extra });

const base = () => {
  seq = 0;
  return {
    audit: [
      entry('sc-remote-query', '\\\\SERVER01 WinLabReport'),
      entry('sc-local-query', 'WinLabReport'),
      entry('compmgmt-connect', 'SERVER01'),
      entry('get-service', 'RpcSs|Running'),
      entry('get-service', 'RpcEptMapper|Running'),
      entry('get-service', 'DcomLaunch|Running'),
      entry('get-nettcpconnection', 'State=Listen LocalPort=135'),
      entry('test-netconnection', 'SERVER01:135', true, { port: 135, tcpTestSucceeded: true }),
      entry('netsh-dynamicport', 'int ipv4 show dynamicport tcp'),
      entry('test-netconnection', 'SERVER01:445', true, { port: 445, tcpTestSucceeded: true }),
      entry('get-smb-connection', 'Get-SmbConnection'),
      entry('rpc-authenticate', 'alice'),
      entry('get-wmiobject-remote', 'SERVER01'),
      entry('cim-session-new', 'SERVER01:Dcom'),
      entry('cim-query', 'SERVER01'),
      entry('cim-session-remove', '1'),
      entry('cim-query', '1', false, { code: 'SessionClosed' }),
      entry('cim-session-new', 'SERVER01:Wsman', false),
      entry('get-winevent', '4624,4625', true, { eventIds: [4624, 4625] })
    ],
    calls: [
      call(SVCCTL, 'QueryServiceStatus', true, { protocol: 'ncacn_np', endpoint: '\\pipe\\svcctl' }),
      call(EPM, 'Map', true, { version: '3.0', endpoint: '135' }),
      call(TEACHING, 'QueryReportStatus', true),
      call(TEACHING, 'QueryReportStatus', false,
        { version: '2.0', code: 1753, failedStage: 'bind',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'version-rejected' } }),
      call('9f1e0002-1234-4567-89ab-0123456789ab', 'QueryReportStatus', false,
        { code: 1753, failedStage: 'mapper', stages: { resolve: 'ok', mapper: 'not-registered' } }),
      call(TEACHING, 'QueryReportStatus', false,
        { code: 1722, failedStage: 'connect',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'failed' } }),
      call(TEACHING, 'QueryReportStatus', true),
      call(TEACHING, 'QueryReportStatus', true,
        { protocol: 'ncacn_np', endpoint: '\\pipe\\winlab-report',
          stages: { resolve: 'ok', mapper: 'skipped', connect: 'ok', bind: 'ok', authn: 'ok', authz: 'ok', dispatch: 'ok' } }),
      call(TEACHING, 'QueryReportStatus', true, { caller: 'alice' }),
      call(TEACHING, 'QueryServiceDiagnostics', false,
        { caller: 'alice', code: 5, failedStage: 'authz',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'ok', authn: 'ok', authz: 'denied' } }),
      call(TEACHING, 'QueryServiceDiagnostics', true),
      call(TEACHING, 'QueryServiceDiagnostics', false,
        { authLevel: 'None', code: 5, failedStage: 'authn',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'ok', authn: 'level-too-low' } }),
      call(TEACHING, 'QueryReportStatus', false,
        { scenario: 'name-resolution', failedStage: 'resolve',
          stages: { resolve: 'failed' } }),
      call(TEACHING, 'QueryReportStatus', false,
        { scenario: 'endpoint-blocked', failedStage: 'connect',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'failed' } }),
      call(TEACHING, 'QueryReportStatus', false,
        { scenario: 'version-mismatch', version: '2.0', code: 1753, failedStage: 'bind',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'version-rejected' } }),
      call(TEACHING, 'QueryServiceDiagnostics', false,
        { scenario: 'permission-denied', caller: 'alice', code: 5, failedStage: 'authz',
          stages: { resolve: 'ok', mapper: 'ok', connect: 'ok', bind: 'ok', authn: 'ok', authz: 'denied' } }),
      call(TEACHING, 'QueryReportStatus', true)
    ],
    netState: { endpointBlocked: false, nameBroken: false, scenario: null },
    listening: [
      { localPort: 135, state: 'Listen', owningProcess: 1000, service: 'RpcEptMapper' },
      { localPort: 445, state: 'Listen', owningProcess: 1004, service: 'LanmanServer' },
      { localPort: 51042, state: 'Listen', owningProcess: 2000, service: 'WinLabReport' }
    ],
    services: [
      { name: 'RpcSs', status: 'Running' },
      { name: 'RpcEptMapper', status: 'Running' },
      { name: 'DcomLaunch', status: 'Running' },
      { name: 'WinLabReport', status: 'Running' }
    ],
    cimSessions: [{ id: 1, computer: 'SERVER01', protocol: 'Dcom', state: 'Disconnected' }],
    events: [
      { record: 1, id: 4624, data: { TargetUserName: 'alice', LogonType: '3' } }
    ]
  };
};

async function run(mode: string, snap: unknown) {
  const lab = buildLabRecordFromSpec(WINDOWS_RPC_LAB);
  const world = new LabWorld({ id: 'rpc-lab-check' });
  const machine = world.createMachine({ id: 'server-01', kind: 'windows-server',
    osProfileId: 'windows-server-2025', computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.rpc', snap);
  const task = WINDOWS_RPC_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}
const modes = WINDOWS_RPC_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 28 RPC checker', () => {
  it('has 10 tasks', () => { expect(modes).toHaveLength(10); });
  it('full stage-trace evidence passes every mode', async () => {
    for (const mode of modes) {
      const r = await run(mode, base());
      expect(r.passed, mode + ': ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('no snapshot passes nothing', async () => {
    for (const mode of modes) expect((await run(mode, null)).passed).toBe(false);
  });
  it('listening ports alone do not prove binding or authorization', async () => {
    const snap = base();
    snap.calls = [];
    expect((await run('uuid-binding', snap)).passed).toBe(false);
    expect((await run('authn-authz', snap)).passed).toBe(false);
    expect((await run('remote-scm', snap)).passed).toBe(false);
  });
});
