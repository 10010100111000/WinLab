import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_RDP_LAB } from '../../labs/presets/windows-rdp';
import { WINDOWS_WINRM_LAB } from '../../labs/presets/windows-winrm';
import { LabWorld } from '../world/LabWorld';
import { evaluateCheckRule } from './LabEvaluator';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { hostPlugins } from '../plugins/PluginRegistry';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-1-2-3-1001';
const BOB = 'S-1-5-21-1-2-3-1002';
const SHARE = 'S-1-5-21-9-9-9-1001';
let seq = 0;
const a = (action: string, ok = true, extra: Record<string, unknown> = {}) =>
  ({ seq: ++seq, action, ok, at: '2027-01-01T00:00:00Z', ...extra });

function clientSnap() {
  seq = 0;
  return {
    computerName: 'WS01',
    audit: [
      a('hostname', true, { detail: 'WS01' }), a('whoami'),
      a('mstsc-connect', true, { detail: 'SERVER01\\alice' }),
      a('test-netconnection', true, { detail: 'SERVER01:3389', tcpTestSucceeded: true }),
      a('test-netconnection', false, { detail: 'SERVER01:3389', tcpTestSucceeded: false }),
      a('test-netconnection', true, { detail: 'SERVER01:3389', tcpTestSucceeded: true }),
      a('test-netconnection', true, { detail: 'SERVER01:5986', tcpTestSucceeded: true }),
      a('invoke-command', true, { detail: 'SERVER01' }),
      a('invoke-command', false, { detail: '192.168.50.10', stage: 'certificate' }),
      a('test-wsman', true, { detail: 'SERVER01', authenticated: false }),
      a('test-wsman', true, { detail: 'SERVER01', authenticated: true }),
      a('test-wsman', false, { detail: 'SERVER01' }),
      a('wsman-get', true, { detail: 'localhost\\Client\\TrustedHosts' }),
      a('wsman-get', true, { detail: 'localhost\\Client\\Auth\\Negotiate' }),
      a('new-pssession', true, { detail: 'SERVER01' }),
      a('enter-pssession', true, { detail: 'SERVER01' }),
      a('exit-pssession', true, { sessionRetained: true }),
      a('remove-pssession', true, { detail: 'SERVER01' }),
      a('invoke-command', false, { detail: 'SERVER01' }),
      a('test-netconnection', true, { detail: 'FILE01:445', tcpTestSucceeded: true }),
      a('test-netconnection', false, { detail: 'SERVER01:5986', tcpTestSucceeded: false }),
      a('smb-list', true, { detail: '\\\\FILE01\\Public', explicitCredential: true })
    ],
    config: { winrm: { trustedHosts: '', listeners: [], endpoints: [], auth: {} },
      rdp: { enabled: true, nla: true, redirectionAllowed: true } },
    users: [], groups: [], services: {}, ports: [], firewall: [],
    rights: {}, system: {}, rdpSessions: [], winrmSessions: [],
    executions: [], events: []
  };
}
function serverSnap() {
  seq = 0;
  return {
    computerName: 'SERVER01',
    audit: [
      a('rdp-connect', false, { detail: 'alice', stage: 'authentication' }),
      a('rdp-connect', true, { detail: 'alice' }),
      a('get-service', true, { detail: 'TermService|Running' }),
      a('get-service', true, { detail: 'WinRM|Running' }),
      a('get-ciminstance', true, { detail: 'Win32_Service' }),
      a('get-ciminstance', true, { detail: 'Win32_TSGeneralSetting' }),
      a('get-nettcpconnection', true, { detail: '3389' }),
      a('rdp-connect', false, { detail: 'bob', stage: 'logon-right' }),
      a('add-localgroupmember', true, { detail: 'S-1-5-32-555' }),
      a('rdp-connect', true, { detail: 'bob' }),
      a('rdp-connect', false, { detail: 'bob', stage: 'logon-right' }),
      a('secedit-export', true),
      a('rdp-connect', true, { detail: 'bob' }),
      a('query-user'), a('query-session'),
      a('rdp-notepad', true, { detail: 'alice' }),
      a('rdp-disconnect', true, { detail: 'alice' }),
      a('rdp-reconnect', true, { detail: 'alice' }),
      a('rdp-lock', true, { detail: 'alice' }),
      a('rdp-logoff', true, { detail: 'alice' }),
      a('rdp-redirect-copy', true, { detail: 'alice' }),
      a('rdp-redirect-copy', false, { detail: 'alice', code: 'RedirectionDenied' }),
      a('get-winevent', true, { detail: 'Security', eventIds: [4624, 4625] }),
      a('get-winevent', true, { detail: '*TerminalServices*', eventIds: [] }),
      a('disable-netfirewallrule', true, { detail: 'RemoteDesktop-UserMode-In-TCP' }),
      a('enable-netfirewallrule', true, { detail: 'RemoteDesktop-UserMode-In-TCP' }),
      a('winrm-invoke', true, { principalName: 'alice', endpoint: 'microsoft.powershell' }),
      a('winrm-enumerate', true),
      a('get-netfirewallrule', true),
      a('winrm-set', true, { enabled: false }),
      a('winrm-set', true, { enabled: true }),
      a('winrm-get', true, { detail: 'service' }),
      a('get-pssessionconfiguration', true),
      a('winrm-invoke', true, { principalName: 'alice', endpoint: 'WinLab.ReadOnly' }),
      a('winrm-endpoint', false, { principalName: 'bob', endpoint: 'WinLab.ReadOnly' }),
      a('winrm-session', true, { principalName: 'alice' }),
      a('winrm-session-invoke', true, { detail: 'param($name) $name' }),
      a('smb-list', false, { detail: '\\\\FILE01\\Public', explicitCredential: false }),
      a('get-winevent', true, { detail: "*WinRM*','*PowerShell*", eventIds: [] }),
      a('get-winevent', true, { detail: 'Microsoft-Windows-WinRM/Operational', eventIds: [] }),
      a('disable-netfirewallrule', true, { detail: 'WINRM-HTTPS-In-TCP' }),
      a('enable-netfirewallrule', true, { detail: 'WINRM-HTTPS-In-TCP' })
    ],
    config: {
      rdp: { enabled: true, nla: true, redirectionAllowed: true, securityLayer: 2 },
      winrm: {
        listeners: [
          { transport: 'HTTPS', port: 5986, hostname: 'SERVER01', thumbprint: 'AA', enabled: true },
          { transport: 'HTTP', port: 5985, hostname: '', thumbprint: '', enabled: false }],
        endpoints: [], auth: { Negotiate: true }, trustedHosts: ''
      }
    },
    users: [
      { name: 'alice', sid: ALICE, disabled: false },
      { name: 'bob', sid: BOB, disabled: false }],
    groups: [
      { name: 'Remote Desktop Users', sid: 'S-1-5-32-555', memberSids: [ALICE] },
      { name: 'Remote Management Users', sid: 'S-1-5-32-580', memberSids: [ALICE] }],
    services: {
      TermService: { status: 'Running' }, WinRM: { status: 'Running' } },
    ports: [
      { port: 3389, serviceName: 'TermService' },
      { port: 5986, serviceName: 'WinRM' }],
    firewall: [],
    rights: {
      SeRemoteInteractiveLogonRight: ['S-1-5-32-544', 'S-1-5-32-555'],
      SeDenyRemoteInteractiveLogonRight: [] },
    system: { rdpEnabled: true, rdpNla: true },
    rdpSessions: [{
      userName: 'alice', userSid: ALICE, sessionId: 2, logonType: 10,
      logonSid: 'S-1-5-5-0-1234', authenticationId: '0x1a2b',
      targetLogonId: '0x1a2b', isElevated: false,
      tokenSids: [ALICE, 'S-1-5-32-555', 'S-1-5-5-0-1234'], state: 'Active' }],
    winrmSessions: [],
    executions: [
      { kind: 'rdp', userName: 'alice', script: 'hostname', ok: true, hostPid: 0 },
      { kind: 'rdp', userName: 'alice', script: 'whoami', ok: true, hostPid: 0 },
      { kind: 'rdp', userName: 'alice', script: 'whoami /all', ok: true, hostPid: 0 },
      { kind: 'rdp', userName: 'alice', script: 'whoami /logonid', ok: true, hostPid: 0 },
      { kind: 'winrm-invoke', userName: 'alice', script: 'hostname; whoami; $PID', ok: true, hostPid: 4200 },
      { kind: 'winrm-invoke', userName: 'alice', script: "$lesson = 'first'", ok: true, hostPid: 4204 },
      { kind: 'winrm-invoke', userName: 'alice', script: 'Get-Variable lesson', ok: true, hostPid: 4208 },
      { kind: 'winrm-session', userName: 'alice', script: "$global:lesson = 'persistent'", ok: true, hostPid: 4212 },
      { kind: 'winrm-session', userName: 'alice', script: '$global:lesson', ok: true, hostPid: 4212 },
      { kind: 'winrm-session', userName: 'alice', script: 'Get-Process -Id $PID', ok: true, hostPid: 4212 },
      { kind: 'winrm-session', userName: 'alice', script: '$using:label', ok: true, hostPid: 4212 },
      { kind: 'winrm-session', userName: 'alice', script: 'param($name) $name', ok: true, hostPid: 4212 }
    ],
    events: [
      { id: 4624, log: 'Security', data: { LogonType: '10', TargetUserName: 'alice' } },
      { id: 4624, log: 'Security', data: { LogonType: '3', TargetUserName: 'alice' } },
      { id: 4625, log: 'Security', data: { TargetLogonId: '0x0' } },
      { id: 4778, log: 'Security', data: {} },
      { id: 4779, log: 'Security', data: {} },
      { id: 1149, log: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', data: {} },
      { id: 21, log: 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', data: {} },
      { id: 24, log: 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', data: {} },
      { id: 6, log: 'Microsoft-Windows-WinRM/Operational', data: {} }
    ]
  };
}
function fileSnap() {
  seq = 0;
  return { computerName: 'FILE01',
    audit: [a('smb-list', true, { explicitCredential: true }),
      a('smb-list', false, { stage: 'second-hop' })],
    users: [{ name: 'shareuser', sid: SHARE }], groups: [], services: {},
    ports: [], firewall: [], rights: {}, system: {}, rdpSessions: [],
    winrmSessions: [], executions: [], events: [], config: {} };
}

async function run(labSpec: typeof WINDOWS_RDP_LAB, mode: string,
  snaps: { client: unknown; server: unknown; file?: unknown }) {
  const lab = buildLabRecordFromSpec(labSpec);
  const world = new LabWorld({ id: `remote-${mode}` });
  const mk = (id: string, name: string, snap: unknown) => {
    const m = world.createMachine({ id, kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', computerName: name });
    m.setVolatile('lab.remote', snap);
  };
  mk('ws-01', 'WS01', snaps.client);
  mk('server-01', 'SERVER01', snaps.server);
  mk('file-01', 'FILE01', snaps.file ?? fileSnap());
  const task = labSpec.tasks.find(t => t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 29 RDP checker', () => {
  it('passes every mode on completed evidence', async () => {
    for (const mode of ['connect', 'service-listener', 'nla', 'group-rights',
      'token', 'disconnect-reconnect', 'redirection', 'logs', 'investigate']) {
      const r = await run(WINDOWS_RDP_LAB, mode,
        { client: clientSnap(), server: serverSnap() });
      expect(r.passed, `${mode}: ${JSON.stringify(r.items)}`).toBe(true);
    }
    const restored = serverSnap(); restored.rdpSessions = [];
    const r = await run(WINDOWS_RDP_LAB, 'restore',
      { client: clientSnap(), server: restored });
    expect(r.passed, JSON.stringify(r.items)).toBe(true);
  });
  it('rejects empty/preseeded state (no operation evidence)', async () => {
    const empty = { audit: [], users: [], groups: [], services: {}, ports: [],
      firewall: [], rights: {}, system: {}, rdpSessions: [],
      winrmSessions: [], executions: [], events: [], config: {} };
    for (const mode of ['connect', 'group-rights', 'token', 'logs']) {
      const r = await run(WINDOWS_RDP_LAB, mode,
        { client: structuredClone(empty), server: structuredClone(empty) });
      expect(r.passed, mode).toBe(false);
    }
  });
  it('token fails if Alice session is elevated/admin', async () => {
    const s = serverSnap();
    (s.rdpSessions[0] as any).isElevated = true;
    (s.rdpSessions[0] as any).tokenSids.push('S-1-5-32-544');
    const r = await run(WINDOWS_RDP_LAB, 'token',
      { client: clientSnap(), server: s });
    expect(r.passed).toBe(false);
  });
});

describe('Lab 30 WinRM checker', () => {
  it('passes every mode on completed evidence', async () => {
    for (const mode of ['where', 'service-listener', 'wsman-layers',
      'cert-trustedhosts', 'endpoint', 'sessions', 'objects', 'second-hop',
      'logs', 'investigate-restore']) {
      const r = await run(WINDOWS_WINRM_LAB, mode,
        { client: clientSnap(), server: serverSnap() });
      expect(r.passed, `${mode}: ${JSON.stringify(r.items)}`).toBe(true);
    }
  });
  it('rejects empty state and wildcard TrustedHosts', async () => {
    const empty = { audit: [], users: [], groups: [], services: {}, ports: [],
      firewall: [], rights: {}, system: {}, rdpSessions: [],
      winrmSessions: [], executions: [], events: [], config: {} };
    const r = await run(WINDOWS_WINRM_LAB, 'where',
      { client: structuredClone(empty), server: structuredClone(empty) });
    expect(r.passed).toBe(false);
    const c = clientSnap();
    (c.config.winrm as any).trustedHosts = '*';
    const r2 = await run(WINDOWS_WINRM_LAB, 'cert-trustedhosts',
      { client: c, server: serverSnap() });
    expect(r2.passed).toBe(false);
  });
});
