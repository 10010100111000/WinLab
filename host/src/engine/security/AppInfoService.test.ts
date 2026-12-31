import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../machine/MachineKernel';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import { LsassSessionEngine } from './LsassSessionEngine';
import { AppInfoService, type VerifiedAdminPrincipal } from './AppInfoService';
import { UacPolicyAuthority, UAC_POLICY_KEY } from './UacPolicy';
import { desktopTokenAccess } from './DesktopTokenAccess';
import { GroupAttributes, TokenAccess } from './TokenManager';

const scope = { labId: 'windows-uac', machineId: 'ws-01' };
const ADMINS = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';
const ADMIN_SID = 'S-1-5-21-1-2-3-1101';
const BOB_SID = 'S-1-5-21-1-2-3-1102';
const BUILTIN_SID = 'S-1-5-21-1-2-3-500';
const DOMAIN_ADMIN_SID = 'S-1-5-21-9-9-9-1101';
const access = TokenAccess.TOKEN_QUERY | TokenAccess.TOKEN_DUPLICATE
  | TokenAccess.TOKEN_ADJUST_PRIVILEGES;

const accounts: Record<string, VerifiedAdminPrincipal & { password: string }> = {
  labadmin: { sid: ADMIN_SID, name: 'labadmin', domain: 'WS01', password: 'Password123!',
    tokenSids: [ADMIN_SID, ADMINS, USERS], isAdmin: true },
  bob: { sid: BOB_SID, name: 'bob', domain: 'WS01', password: 'WinLab2026!',
    tokenSids: [BOB_SID, USERS], isAdmin: false }
};

function setup(policy: Record<string, number> = {}) {
  const machine = new MachineKernel({ id: scope.machineId, kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const registry = new RegistryEngine(machine);
  registry.initialize();
  for (const [name, value] of Object.entries(policy))
    registry.setValue(UAC_POLICY_KEY, name, 'REG_DWORD', value, { subject: SYSTEM, userSid: null });
  registry.dispose();
  const policyAuthority = new UacPolicyAuthority();
  policyAuthority.snapshot(machine); // boot-effective capture
  let clock = 1_000_000;
  const lsass = new LsassSessionEngine(() => clock, undefined,
    () => policyAuthority.tokenPolicy(machine));
  const appInfo = new AppInfoService({
    lsass, policyAuthority,
    machine: id => id === machine.id ? machine : undefined,
    verifyCredentials: async (_lab, _machine, username, password) => {
      const account = accounts[username.toLowerCase()];
      if (!account || account.password !== password) return null;
      const { password: _ignored, ...principal } = account;
      return principal;
    },
    now: () => clock
  });
  const logon = (username: string, principalSid: string, tokenSids: string[],
    logonType: 'Interactive' | 'Service' | 'Network' | 'Batch' | 'RemoteInteractive' = 'Interactive',
    authPackage: 'NTLM' | 'Kerberos' = 'NTLM') => {
    const session = lsass.registerLogonSession({ ...scope, username, domain: 'WS01',
      principalSid, tokenSids, logonType, authPackage, logonServer: 'WS01',
      desktop: logonType === 'Interactive', replaceExisting: false,
      sessionId: logonType === 'Interactive' || logonType === 'RemoteInteractive' ? 1 : 0 });
    const handle = lsass.tokens.openTrusted(scope, session.tokenId, access);
    return { session, handle, token: lsass.tokens.query(scope, handle) };
  };
  const setPolicy = (name: string, value: number) => {
    const reg = new RegistryEngine(machine);
    reg.setValue(UAC_POLICY_KEY, name, 'REG_DWORD', value, { subject: SYSTEM, userSid: null });
    reg.dispose();
  };
  return { machine, lsass, appInfo, policyAuthority, logon, setPolicy,
    advance: (ms: number) => { clock += ms; },
    admin: () => logon('labadmin', ADMIN_SID, [ADMINS, USERS]),
    bob: () => logon('bob', BOB_SID, [USERS]) };
}

const denyOnlyAdmins = (token: { groups: Array<{ sid: string; attributes: number }> }) =>
  token.groups.find(group => group.sid === ADMINS)?.attributes
    === GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY;

describe('M5 UAC AppInfo authority', () => {
  it('consent approval issues a full-token duplicate and leaves the filtered token and desktop unchanged', async () => {
    const env = setup();
    const { handle, token } = env.admin();
    expect(token).toMatchObject({ elevationType: 'TokenElevationTypeLimited',
      integrityLevel: 'Medium', isElevated: false,
      virtualizationAllowed: true, virtualizationEnabled: true });
    expect(denyOnlyAdmins(token)).toBe(true);
    expect(token.groups.some(group => group.sid === ADMINS)).toBe(true); // deny-only, not deleted

    const begin = env.appInfo.begin(scope, handle, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, status: 'prompt-required', prompt: 'consent',
      behavior: 5, secureDesktop: 'simulated' });
    const done = await env.appInfo.complete(scope,
      (begin as { requestId: string }).requestId, { decision: 'approve' });
    expect(done.ok && done.status).toBe('approved');
    const elevated = env.lsass.tokens.query(scope, (done as { handle: import('./TokenManager').TokenHandle }).handle);
    expect(elevated).toMatchObject({ userSid: ADMIN_SID, elevationType: 'TokenElevationTypeFull',
      integrityLevel: 'High', isElevated: true, virtualizationEnabled: false });
    expect((elevated.groups.find(group => group.sid === ADMINS)?.attributes ?? 0)
      & GroupAttributes.SE_GROUP_ENABLED).toBeTruthy();
    expect(elevated.privileges.some(p => p.name === 'SeDebugPrivilege')).toBe(true);
    // Original filtered token untouched; elevation is per new process.
    expect(env.lsass.tokens.query(scope, handle)).toEqual(token);
    expect(env.appInfo.audit(scope).map(a => a.result)).toEqual(['approved-consent']);
  });

  it('consent cancellation creates no token and the request cannot be replayed', async () => {
    const env = setup();
    const { handle } = env.admin();
    const begin = env.appInfo.begin(scope, handle, { appName: 'cmd.exe' });
    const id = (begin as { requestId: string }).requestId;
    expect(await env.appInfo.complete(scope, id, { decision: 'cancel' }))
      .toMatchObject({ ok: true, status: 'cancelled' });
    expect(await env.appInfo.complete(scope, id, { decision: 'approve' }))
      .toMatchObject({ ok: false, code: 'RequestReplay' });
    expect(env.appInfo.audit(scope).map(a => a.result)).toEqual(['cancelled', 'replay-rejected']);
  });

  it('standard user credential elevation runs as the administrator and leaves the caller token unchanged', async () => {
    const env = setup();
    const { handle, token } = env.bob();
    const begin = env.appInfo.begin(scope, handle, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, status: 'prompt-required', prompt: 'credentials', behavior: 3 });
    const id = (begin as { requestId: string }).requestId;
    // Wrong password: request stays pending for a retry, nothing issued.
    expect(await env.appInfo.complete(scope, id,
      { decision: 'approve', username: 'labadmin', password: 'wrong' }))
      .toMatchObject({ ok: false, status: 'pending', code: 'InvalidCredentials' });
    // A standard user's own credentials are not an administrator.
    expect(await env.appInfo.complete(scope, id,
      { decision: 'approve', username: 'bob', password: 'WinLab2026!' }))
      .toMatchObject({ ok: false, status: 'pending' });
    const done = await env.appInfo.complete(scope, id,
      { decision: 'approve', username: 'WS01\\labadmin', password: 'Password123!' });
    expect(done).toMatchObject({ ok: true, status: 'approved',
      principal: { sid: ADMIN_SID, name: 'labadmin' } });
    const elevated = env.lsass.tokens.query(scope, (done as { handle: import('./TokenManager').TokenHandle }).handle);
    expect(elevated).toMatchObject({ userSid: ADMIN_SID, integrityLevel: 'High', isElevated: true });
    expect(env.lsass.tokens.query(scope, handle)).toEqual(token);
    expect(JSON.stringify(env.appInfo.audit(scope))).not.toContain('Password123!');
    expect(env.appInfo.audit(scope).map(a => a.result))
      .toEqual(['credential-failed', 'credential-failed', 'approved-credentials']);
    // Replay of the completed request is rejected.
    expect(await env.appInfo.complete(scope, id,
      { decision: 'approve', username: 'labadmin', password: 'Password123!' }))
      .toMatchObject({ ok: false, code: 'RequestReplay' });
  });

  it('rejects forged approval flags, forged projections and unknown or cross-machine requests', async () => {
    const env = setup();
    const { handle, session } = env.admin();
    expect(env.appInfo.begin(scope, handle, { appName: 'cmd.exe', approved: true }))
      .toMatchObject({ ok: false, code: 'ForgedApproval' });
    expect(env.appInfo.begin(scope, handle, { appName: 'cmd.exe', isElevated: true }))
      .toMatchObject({ ok: false, code: 'ForgedApproval' });
    const begin = env.appInfo.begin(scope, handle, { appName: 'cmd.exe' });
    const id = (begin as { requestId: string }).requestId;
    expect(await env.appInfo.complete(scope, id, { decision: 'approve', approved: true }))
      .toMatchObject({ ok: false, code: 'ForgedApproval' });
    expect(await env.appInfo.complete({ ...scope, machineId: 'other' }, id, { decision: 'approve' }))
      .toMatchObject({ ok: false, code: 'UnknownRequest' });
    expect(await env.appInfo.complete(scope, 'no-such-request', { decision: 'approve' }))
      .toMatchObject({ ok: false, code: 'UnknownRequest' });

    const desktop = desktopTokenAccess(env.lsass, scope.labId, env.machine, env.appInfo);
    const view = desktop.interactive(session.logonId)!.currentToken;
    const forged = { ...view, isElevated: true, integrityLevel: 'High' };
    expect(desktop.beginElevation(forged, { appName: 'cmd.exe' }))
      .toMatchObject({ ok: false, code: 'InvalidToken' });
    expect(desktop.interactive(session.logonId)!.linkedToken).toBeNull();
    desktop.dispose();
  });

  it('EnableLUA off gives administrators a full token with no prompt; toggling it needs a restart', async () => {
    const env = setup({ EnableLUA: 0 });
    const { handle, token } = env.admin();
    expect(token).toMatchObject({ elevationType: 'TokenElevationTypeDefault',
      integrityLevel: 'High', isElevated: true, linkedTokenId: null });
    expect(denyOnlyAdmins(token)).toBe(false);
    const begin = env.appInfo.begin(scope, handle, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, status: 'already-elevated', prompt: 'none' });

    // Turning EnableLUA back on mid-boot: configured changes, effective does not.
    env.setPolicy('EnableLUA', 1);
    const snapshot = env.policyAuthority.snapshot(env.machine);
    expect(snapshot.configured.EnableLUA).toBe(1);
    expect(snapshot.effective.EnableLUA).toBe(0);
    expect(snapshot.rebootRequired).toBe(true);
    // After shutdown the boot snapshot is dropped and the new value applies.
    env.policyAuthority.clear(env.machine.id);
    expect(env.policyAuthority.snapshot(env.machine).effective.EnableLUA).toBe(1);
    expect(env.policyAuthority.snapshot(env.machine).rebootRequired).toBe(false);
  });

  it('built-in Administrator is exempt by default and split when FilterAdministratorToken=1', async () => {
    const exempt = setup();
    const builtin = exempt.logon('Administrator', BUILTIN_SID, [ADMINS, USERS]);
    expect(builtin.token).toMatchObject({ elevationType: 'TokenElevationTypeDefault',
      integrityLevel: 'High', isElevated: true, linkedTokenId: null });
    expect(exempt.appInfo.begin(scope, builtin.handle, { appName: 'cmd.exe' }))
      .toMatchObject({ ok: true, status: 'already-elevated' });

    const filtered = setup({ FilterAdministratorToken: 1 });
    const split = filtered.logon('Administrator', BUILTIN_SID, [ADMINS, USERS]);
    expect(split.token).toMatchObject({ elevationType: 'TokenElevationTypeLimited',
      integrityLevel: 'Medium', isElevated: false });
    expect(denyOnlyAdmins(split.token)).toBe(true);
    const begin = filtered.appInfo.begin(scope, split.handle, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, prompt: 'consent' });
    const done = await filtered.appInfo.complete(scope,
      (begin as { requestId: string }).requestId, { decision: 'approve' });
    expect(filtered.lsass.tokens.query(scope, (done as { handle: import('./TokenManager').TokenHandle }).handle))
      .toMatchObject({ userSid: BUILTIN_SID, integrityLevel: 'High', isElevated: true });
  });

  it('service, batch and network logons get no interactive prompt; remote UAC filters local admins only', () => {
    const env = setup();
    const service = env.logon('svc', ADMIN_SID, [ADMINS, USERS], 'Service');
    expect(service.token).toMatchObject({ elevationType: 'TokenElevationTypeDefault',
      integrityLevel: 'High', isElevated: true, linkedTokenId: null });
    expect(denyOnlyAdmins(service.token)).toBe(false);
    expect(env.appInfo.begin(scope, service.handle, { appName: 'cmd.exe' }))
      .toMatchObject({ ok: false, code: 'ElevationNotAvailable' });

    const batch = env.logon('labadmin', ADMIN_SID, [ADMINS, USERS], 'Batch');
    expect(batch.token.linkedTokenId).toBeNull();
    expect(denyOnlyAdmins(batch.token)).toBe(false);

    // Remote UAC: local admin over the network is filtered, no linked token.
    const network = env.logon('labadmin', ADMIN_SID, [ADMINS, USERS], 'Network');
    expect(network.token).toMatchObject({ tokenType: 'TokenImpersonation',
      elevationType: 'TokenElevationTypeLimited', integrityLevel: 'Medium', isElevated: false });
    expect(denyOnlyAdmins(network.token)).toBe(true);
    expect(network.token.linkedTokenId).toBeNull();
    expect(env.appInfo.begin(scope, network.handle, { appName: 'cmd.exe' }))
      .toMatchObject({ ok: false, code: 'ElevationNotAvailable' });

    // Domain admin over the network is not remote-filtered.
    const domain = env.logon('domadmin', DOMAIN_ADMIN_SID, [ADMINS, USERS], 'Network', 'Kerberos');
    expect(domain.token).toMatchObject({ integrityLevel: 'High', isElevated: true });
    expect(denyOnlyAdmins(domain.token)).toBe(false);

    // LocalAccountTokenFilterPolicy=1 restores the full network token.
    const open = setup({ LocalAccountTokenFilterPolicy: 1 });
    const full = open.logon('labadmin', ADMIN_SID, [ADMINS, USERS], 'Network');
    expect(full.token).toMatchObject({ integrityLevel: 'High', isElevated: true });
    expect(denyOnlyAdmins(full.token)).toBe(false);
  });

  it('execution levels: asInvoker never elevates, highestAvailable only for admins, requireAdministrator always prompts', async () => {
    const env = setup();
    const admin = env.admin();
    const bob = env.bob();
    for (const caller of [admin, bob]) {
      const begin = env.appInfo.begin(scope, caller.handle,
        { appName: 'app.exe', executionLevel: 'asInvoker' });
      expect(begin).toMatchObject({ ok: true, status: 'not-required', prompt: 'none' });
      expect(env.lsass.tokens.query(scope, (begin as { handle: import('./TokenManager').TokenHandle }).handle).integrityLevel)
        .toBe('Medium');
    }
    expect(env.appInfo.begin(scope, bob.handle,
      { appName: 'app.exe', executionLevel: 'highestAvailable' }))
      .toMatchObject({ ok: true, status: 'not-required' });
    expect(env.appInfo.begin(scope, admin.handle,
      { appName: 'app.exe', executionLevel: 'highestAvailable' }))
      .toMatchObject({ ok: true, status: 'prompt-required', prompt: 'consent' });
    expect(env.appInfo.begin(scope, bob.handle,
      { appName: 'app.exe', executionLevel: 'requireAdministrator' }))
      .toMatchObject({ ok: true, status: 'prompt-required', prompt: 'credentials' });
    expect(env.appInfo.begin(scope, admin.handle,
      { appName: 'app.exe', executionLevel: 'requireAdministrator' }))
      .toMatchObject({ ok: true, status: 'prompt-required', prompt: 'consent' });
  });

  it('honors consent behavior policy: silent admin, credential admin, auto-deny standard user', async () => {
    const silent = setup({ ConsentPromptBehaviorAdmin: 0 });
    const admin = silent.admin();
    const begin = silent.appInfo.begin(scope, admin.handle, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, status: 'approved', prompt: 'none' });
    expect(silent.lsass.tokens.query(scope, (begin as { handle: import('./TokenManager').TokenHandle }).handle).integrityLevel)
      .toBe('High');
    expect(silent.appInfo.audit(scope).map(a => a.result)).toEqual(['silent']);

    const credential = setup({ ConsentPromptBehaviorAdmin: 1, PromptOnSecureDesktop: 0 });
    const caller = credential.admin();
    const prompt = credential.appInfo.begin(scope, caller.handle, { appName: 'cmd.exe' });
    expect(prompt).toMatchObject({ ok: true, prompt: 'credentials', secureDesktop: 'not-used' });
    const id = (prompt as { requestId: string }).requestId;
    // Another administrator's credentials do not satisfy an admin credential prompt.
    expect(await credential.appInfo.complete(scope, id,
      { decision: 'approve', username: 'bob', password: 'WinLab2026!' }))
      .toMatchObject({ ok: false, status: 'pending' });
    const done = await credential.appInfo.complete(scope, id,
      { decision: 'approve', username: 'labadmin', password: 'Password123!' });
    expect(done).toMatchObject({ ok: true, status: 'approved', principal: null });
    expect(credential.lsass.tokens.query(scope, (done as { handle: import('./TokenManager').TokenHandle }).handle).userSid)
      .toBe(ADMIN_SID);

    const deny = setup({ ConsentPromptBehaviorUser: 0 });
    const bob = deny.bob();
    expect(deny.appInfo.begin(scope, bob.handle, { appName: 'cmd.exe' }))
      .toMatchObject({ ok: false, code: 'ElevationDenied' });
    expect(deny.appInfo.audit(scope).map(a => a.result)).toEqual(['auto-denied']);
  });

  it('requests expire, ids are unique, and virtualization policy is metadata on the token', async () => {
    const env = setup({ EnableVirtualization: 0 });
    const bob = env.bob();
    expect(bob.token).toMatchObject({ virtualizationAllowed: false, virtualizationEnabled: false });
    const first = env.appInfo.begin(scope, bob.handle, { appName: 'a.exe' });
    const second = env.appInfo.begin(scope, bob.handle, { appName: 'b.exe' });
    expect((first as { requestId: string }).requestId)
      .not.toBe((second as { requestId: string }).requestId);
    env.advance(121_000);
    expect(await env.appInfo.complete(scope, (first as { requestId: string }).requestId,
      { decision: 'approve', username: 'labadmin', password: 'Password123!' }))
      .toMatchObject({ ok: false, code: 'RequestExpired' });
  });
});
