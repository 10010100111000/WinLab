import { describe, expect, it } from 'vitest';
import { GroupAttributes as Group, isEnabledGroup, PrivilegeAttributes as Privilege,
  TokenAccess as Access, TokenManager, type TokenSeed } from './TokenManager';
import { makeLogonToken } from './LogonTokenFactory';
import { LsassSessionEngine } from './LsassSessionEngine';
import { desktopTokenAccess } from './DesktopTokenAccess';
import { MachineKernel } from '../machine/MachineKernel';
import { interactiveGroups } from './InteractiveLogonPolicy';

const scope = { labId: 'lab', machineId: 'server' };
const userSid = 'S-1-5-21-1-2-3-1101';
const adminSid = 'S-1-5-32-544';
const usersSid = 'S-1-5-32-545';
const extraGroup = 'S-1-5-21-1-2-3-2501';
const primary = { tokenType: 'TokenPrimary', impersonationLevel: null } as const;
const identification = { tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityIdentification' } as const;
const impersonation = { tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityImpersonation' } as const;
const fullAccess = Access.TOKEN_QUERY | Access.TOKEN_DUPLICATE | Access.TOKEN_ADJUST_PRIVILEGES
  | Access.TOKEN_ADJUST_GROUPS | Access.TOKEN_ADJUST_DEFAULT;
const defaultLogon = { ...scope, username: 'alice', domain: 'SERVER', principalSid: userSid,
  logonType: 'Interactive', authPackage: 'NTLM', logonServer: 'SERVER' } as const;

function seed(groupSids = [usersSid]) {
  return makeLogonToken({
    logonId: '0x123', principalSid: userSid, tokenSids: groupSids, logonType: 'Interactive', local: true, sessionId: 1
  }, {});
}

describe('Authoritative access tokens', () => {
  it('issues distinct token identities and scopes handles and lookup to the issuing lab and machine', () => {
    const manager = new TokenManager();
    const id = manager.create(scope, seed().current);
    const other = manager.create(scope, seed().current);
    const handle = manager.openTrusted(scope, id, fullAccess);
    const copy = manager.duplicate(scope, handle, primary, fullAccess);
    const original = manager.query(scope, handle);
    const duplicate = manager.query(scope, copy);
    expect(new Set([id, other, duplicate.tokenId]).size).toBe(3);
    expect(duplicate.authenticationId).toBe(original.authenticationId);
    expect(duplicate.userSid).toBe(original.userSid);
    for (const foreign of [{ ...scope, machineId: 'other' }, { ...scope, labId: 'other' }]) {
      expect(() => manager.openTrusted(foreign, id, Access.TOKEN_QUERY)).toThrow('unavailable');
      expect(() => manager.query(foreign, handle)).toThrow('Invalid token handle');
      expect(() => manager.adjustPrivileges(foreign, handle, [])).toThrow('Invalid token handle');
    }
  });

  it('maintains enabled, disabled, mandatory, deny-only, resource, logon and integrity attributes', () => {
    const manager = new TokenManager();
    const { current, linked } = seed([usersSid, adminSid]);
    current.groups.push({ sid: extraGroup, attributes: Group.SE_GROUP_RESOURCE | Group.SE_GROUP_ENABLED_BY_DEFAULT });
    const handle = manager.openTrusted(scope, manager.create(scope, current, linked), fullAccess);
    const before = manager.query(scope, handle);
    expect(before.integritySid).toBe('S-1-16-8192');
    expect(before.groups.find(group => group.sid === 'S-1-5-5-0-291')?.attributes).toBe(0xc0000007);
    expect(before.groups.some(group => group.sid.startsWith('S-1-16-'))).toBe(false);
    expect(before.groups.find(group => group.sid === adminSid)?.attributes).toBe(Group.SE_GROUP_USE_FOR_DENY_ONLY);
    expect(before.groups.filter(isEnabledGroup).map(group => group.sid)).not.toContain(extraGroup);
    expect(() => manager.adjustGroups(scope, handle, [{ sid: usersSid, enabled: false }])).toThrow();
    expect(() => manager.adjustGroups(scope, handle, [{ sid: adminSid, enabled: true }])).toThrow();
    const duplicate = manager.duplicate(scope, handle, primary, fullAccess);
    expect(manager.query(scope, duplicate).groups).toEqual(before.groups);
    manager.adjustGroups(scope, duplicate, [{ sid: extraGroup, enabled: true }]);
    expect(manager.query(scope, duplicate).groups.filter(isEnabledGroup).map(group => group.sid)).toContain(extraGroup);
    expect(manager.query(scope, handle)).toEqual(before);
    expect(() => manager.create(scope, { ...current,
      groups: [{ sid: 'S-1-16-8192', attributes: Group.SE_GROUP_ENABLED }] })).toThrow();
  });

  it('adjusts held privileges with partial success, preserves state on denial and never restores a removed entry', () => {
    const manager = new TokenManager();
    const id = manager.create(scope, seed().current);
    const handle = manager.openTrusted(scope, id, fullAccess);
    const queryOnly = manager.openTrusted(scope, id, Access.TOKEN_QUERY);
    const requests = [{ name: 'SeTimeZonePrivilege', attributes: Privilege.SE_PRIVILEGE_ENABLED },
      { name: 'SeDebugPrivilege', attributes: Privilege.SE_PRIVILEGE_ENABLED }];
    expect(() => manager.adjustPrivileges(scope, queryOnly, requests)).toThrow('Insufficient');
    expect(() => manager.duplicate(scope, queryOnly, primary, Access.TOKEN_QUERY)).toThrow('Insufficient');
    expect(() => manager.adjustGroups(scope, queryOnly, [])).toThrow('Insufficient');
    const before = manager.query(scope, handle);
    const copy = manager.duplicate(scope, handle, primary, fullAccess);
    const adjust = manager.adjustPrivileges(scope, copy, requests);
    expect(adjust).toMatchObject({ ok: true, lastError: 1300, code: 'ERROR_NOT_ALL_ASSIGNED',
      previousState: [{ name: 'SeTimeZonePrivilege', attributes: 0 }] });
    const getPrivilege = () => manager.query(scope, copy).privileges.find(item => item.name === requests[0].name);
    expect(getPrivilege()?.attributes).toBe(Privilege.SE_PRIVILEGE_ENABLED);
    const changed = manager.query(scope, copy).modifiedId;
    manager.adjustPrivileges(scope, copy, [{ name: requests[0].name, attributes: 0 }]);
    expect(getPrivilege()?.attributes).toBe(0);
    expect(manager.query(scope, copy).modifiedId).not.toEqual(changed);
    expect(manager.adjustPrivileges(scope, copy, [{ name: requests[0].name,
      attributes: Privilege.SE_PRIVILEGE_REMOVED }]).previousState).toEqual([]);
    expect(getPrivilege()).toBeUndefined();
    expect(manager.adjustPrivileges(scope, copy, [requests[0]]).lastError).toBe(1300);
    expect(manager.query(scope, handle)).toEqual(before);
  });

  it('validates token kinds, preserves integrity on duplication and rejects integrity escalation', () => {
    const manager = new TokenManager();
    const handle = manager.openTrusted(scope, manager.create(scope, seed().current), fullAccess);
    const copy = manager.duplicate(scope, handle, identification, fullAccess);
    expect(manager.query(scope, copy)).toMatchObject({ ...identification, integrityLevel: 'Medium' });
    expect(() => manager.duplicate(scope, copy, impersonation, fullAccess)).toThrow('impersonation level');
    expect(() => manager.duplicate(scope, copy, primary, fullAccess)).toThrow('impersonation level');
    expect(() => manager.duplicate(scope, handle, { ...primary, impersonationLevel: 'SecurityDelegation' } as unknown as TokenSeed,
      fullAccess)).toThrow('Invalid token type');
    expect(() => manager.lowerIntegrity(scope, handle, 'System')).toThrow('cannot be raised');
    manager.lowerIntegrity(scope, copy, 'Low');
    expect(manager.query(scope, copy)).toMatchObject({ integrityRid: 4096, integritySid: 'S-1-16-4096' });
    expect(manager.query(scope, handle).integrityLevel).toBe('Medium');
  });

  it('keeps full and limited tokens independent, including across linked duplication and handle closure', () => {
    const manager = new TokenManager();
    const { current, linked } = seed([usersSid, adminSid]);
    const id = manager.create(scope, current, linked);
    const limited = manager.openTrusted(scope, id, fullAccess);
    const full = manager.openLinked(scope, limited, fullAccess)!;
    const copy = manager.duplicate(scope, full, primary, fullAccess);
    const fullToken = manager.query(scope, full);
    expect(fullToken).toMatchObject({ elevationType: 'TokenElevationTypeFull', integrityLevel: 'High', linkedTokenId: id });
    expect(fullToken.tokenId).not.toBe(id);
    expect(manager.query(scope, limited)).toMatchObject({ elevationType: 'TokenElevationTypeLimited',
      integrityLevel: 'Medium', linkedTokenId: fullToken.tokenId });
    expect(manager.query(scope, limited).privileges.some(item => item.name === 'SeDebugPrivilege')).toBe(false);
    manager.adjustPrivileges(scope, full, [{ name: 'SeDebugPrivilege', attributes: Privilege.SE_PRIVILEGE_ENABLED }]);
    expect(manager.query(scope, full).privileges.find(item => item.name === 'SeDebugPrivilege')?.attributes)
      .toBe(Privilege.SE_PRIVILEGE_ENABLED);
    expect(manager.query(scope, copy).privileges.find(item => item.name === 'SeDebugPrivilege')?.attributes).toBe(0);
    manager.releaseOwner(scope, id);
    manager.close(scope, limited);
    manager.close(scope, full);
    expect(() => manager.query(scope, full)).toThrow('Invalid token handle');
    const link = manager.openLinked(scope, copy, Access.TOKEN_QUERY)!;
    expect(manager.query(scope, link).tokenId).toBe(id);
    manager.close(scope, link);
    manager.close(scope, copy);
    expect(() => manager.openTrusted(scope, id, Access.TOKEN_QUERY)).toThrow('unavailable');
    expect(() => manager.openTrusted(scope, fullToken.tokenId, Access.TOKEN_QUERY)).toThrow('unavailable');
  });

  it('captures group and privilege policy and keeps issued frontend views read-only and live', () => {
    const configured = [usersSid];
    const engine = new LsassSessionEngine(Date.now, undefined,
      () => ({ rights: { SeDebugPrivilege: configured } }));
    const kernel = new MachineKernel({ id: scope.machineId, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'SERVER' });
    const desktop = desktopTokenAccess(engine, scope.labId, kernel);
    const groupSids = [usersSid];
    const first = engine.registerLogonSession({ ...defaultLogon, tokenSids: groupSids, localPassword: 'sensitive test input' });
    const firstView = desktop.interactive(first.logonId)!.currentToken;
    groupSids.push(extraGroup);
    configured.splice(0, 1);
    expect(firstView.tokenSids).not.toContain(extraGroup);
    expect(firstView.privileges.some(item => item.name === 'SeDebugPrivilege')).toBe(true);
    expect(() => firstView.privileges.push({} as never)).toThrow();
    expect(() => Reflect.set(firstView, 'privileges', [])).not.toThrow();
    expect(firstView.privileges.some(item => item.name === 'SeDebugPrivilege')).toBe(true);
    expect(desktop.adjustPrivileges({ ...firstView }, [{ name: 'SeDebugPrivilege', attributes: 2 }]).ok).toBe(false);
    expect(desktop.adjustPrivileges(firstView, [{ name: 'SeDebugPrivilege', attributes: 2 }]).ok).toBe(true);
    expect(firstView.privileges.find(item => item.name === 'SeDebugPrivilege')?.enabled).toBe(true);
    expect(JSON.stringify(firstView)).not.toMatch(/sensitive test input|localPassword|ntHash|verifier|kerberosKey/i);
    const second = engine.registerLogonSession({ ...defaultLogon, tokenSids: groupSids });
    const secondView = desktop.interactive(second.logonId)!.currentToken;
    expect(secondView.tokenSids).toContain(extraGroup);
    expect(secondView.privileges.some(item => item.name === 'SeDebugPrivilege')).toBe(false);
    expect(firstView.tokenSids).not.toContain(extraGroup);
    engine.logoffSession(scope.labId, scope.machineId, second.logonId);
    expect(secondView.userSid).toBe(userSid);
    engine.clearMachine(scope.labId, scope.machineId);
    expect(() => secondView.tokenId).toThrow('Invalid token handle');
    desktop.dispose();
  });

  it('rejects forged frontend projections claiming extra groups or privileges', () => {
    const engine = new LsassSessionEngine();
    const kernel = new MachineKernel({ id: scope.machineId, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'SERVER' });
    const desktop = desktopTokenAccess(engine, scope.labId, kernel);
    const session = engine.registerLogonSession({ ...defaultLogon, tokenSids: [usersSid] });
    const view = desktop.interactive(session.logonId)!.currentToken;
    const forged = { ...view, tokenSids: [...view.tokenSids, adminSid],
      privileges: [...view.privileges, { name: 'SeDebugPrivilege', enabled: true }] };
    expect(desktop.getIssued(forged)).toBeNull();
    expect(desktop.getIssued(view)).toBe(view);
    expect(desktop.adjustPrivileges(forged, [{ name: 'SeDebugPrivilege', attributes: 2 }]).ok).toBe(false);
    expect(desktop.authorizeLogonType(forged, 'Interactive').ok).toBe(false);
    expect(view.tokenSids).not.toContain(adminSid);
    desktop.dispose();
  });

  it('closed handles cannot be reused and restart invalidation kills issued tokens', () => {
    const manager = new TokenManager();
    const id = manager.create(scope, seed().current);
    const handle = manager.openTrusted(scope, id, fullAccess);
    manager.close(scope, handle);
    expect(() => manager.query(scope, handle)).toThrow('Invalid token handle');
    expect(() => manager.close(scope, handle)).toThrow('Invalid token handle');
    expect(() => manager.adjustPrivileges(scope, handle, [])).toThrow('Invalid token handle');
    const live = manager.openTrusted(scope, id, fullAccess);
    manager.invalidate(scope.labId, scope.machineId);
    expect(() => manager.query(scope, live)).toThrow('Invalid token handle');
    expect(() => manager.openTrusted(scope, id, Access.TOKEN_QUERY)).toThrow('unavailable');
  });

  it('group membership changes affect only new logons, never issued tokens', () => {
    const engine = new LsassSessionEngine();
    const aliases = [{ id: 'admins', name: 'Administrators', sid: adminSid, builtIn: true, members: [] as string[] }];
    const logon = () => engine.registerLogonSession({ ...defaultLogon,
      tokenSids: interactiveGroups(userSid, [usersSid], aliases) });
    const kernel = new MachineKernel({ id: scope.machineId, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'SERVER' });
    const desktop = desktopTokenAccess(engine, scope.labId, kernel);
    const first = desktop.interactive(logon().logonId)!.currentToken;
    expect(first.tokenSids).not.toContain(adminSid);
    aliases[0].members.push(userSid);
    const second = desktop.interactive(logon().logonId)!.currentToken;
    expect(second.tokenSids).toContain(adminSid);
    expect(first.tokenSids).not.toContain(adminSid);
    desktop.dispose();
  });
});
