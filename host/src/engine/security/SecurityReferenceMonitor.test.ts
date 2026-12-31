import { describe, expect, it } from 'vitest';
import { GroupAttributes as Group, PrivilegeAttributes as Privilege,
  TokenAccess as Access, TokenManager } from './TokenManager';
import { makeLogonToken } from './LogonTokenFactory';
import { READ_CONTROL, WRITE_DAC, srmAccessCheck, subjectFromSids,
  type SrmDescriptor } from './SecurityReferenceMonitor';
import { desktopTokenAccess } from './DesktopTokenAccess';
import { LsassSessionEngine } from './LsassSessionEngine';
import { MachineKernel } from '../machine/MachineKernel';
import { grantAccess, RIGHTS } from '../objects/registry/RegistryAccess';
import { ServiceManager } from '../machine/ServiceManager';

const alice = 'S-1-5-21-1-2-3-1101';
const bob = 'S-1-5-21-1-2-3-1102';
const readers = 'S-1-5-21-1-2-3-2501';
const admins = 'S-1-5-32-544';
const READ = 0x1;
const WRITE = 0x2;

const descriptor = (aces: SrmDescriptor['dacl'], extra: Partial<SrmDescriptor> = {}): SrmDescriptor =>
  ({ ownerSid: admins, dacl: aces, ...extra });
const allow = (sid: string, mask: number, extra = {}) => ({ sid, type: 'allow' as const, mask, ...extra });
const deny = (sid: string, mask: number, extra = {}) => ({ sid, type: 'deny' as const, mask, ...extra });

describe('host SRM access check', () => {
  it('deny-only group ACEs never grant, but deny ACEs still match them', () => {
    const subject = subjectFromSids({ userSid: alice, enabledSids: [alice],
      denyOnlySids: [admins] });
    expect(srmAccessCheck(subject, descriptor([allow(admins, READ)]), READ).granted).toBe(false);
    const denied = srmAccessCheck(subject,
      descriptor([allow(alice, READ), deny(admins, READ)]), READ);
    expect(denied.granted).toBe(false);
    expect(denied.deniedByAceIndex).toBe(1);
  });

  it('disabled groups match neither allow nor deny ACEs', () => {
    const subject = subjectFromSids({ userSid: alice, enabledSids: [alice],
      disabledSids: [readers] });
    expect(srmAccessCheck(subject, descriptor([allow(readers, READ)]), READ).granted).toBe(false);
    expect(srmAccessCheck(subject,
      descriptor([deny(readers, READ), allow(alice, READ)]), READ).granted).toBe(true);
  });

  it('explicit deny wins in canonical order; explicit allow beats inherited deny', () => {
    const subject = subjectFromSids({ userSid: alice, enabledSids: [alice, readers] });
    // Stored allow-first, but canonical order evaluates explicit deny first.
    expect(srmAccessCheck(subject,
      descriptor([allow(readers, READ), deny(alice, READ)]), READ).granted).toBe(false);
    // The same list in stored order grants: the walk stops at the allow.
    expect(srmAccessCheck(subject,
      descriptor([allow(readers, READ), deny(alice, READ)]), READ,
      { order: 'stored' }).granted).toBe(true);
    // Explicit allow is decided before an inherited deny.
    expect(srmAccessCheck(subject,
      descriptor([deny(readers, READ, { inherited: true }), allow(alice, READ)]), READ)
      .granted).toBe(true);
    // A deny of Write never blocks Read.
    expect(srmAccessCheck(subject,
      descriptor([deny(alice, WRITE), allow(alice, READ)]), READ).granted).toBe(true);
  });

  it('mandatory integrity NoWriteUp blocks a low token writing up, before owner rights', () => {
    const low = subjectFromSids({ userSid: alice, enabledSids: [alice], integrityRid: 4096 });
    const mediumObject = descriptor([allow(alice, READ | WRITE)]);
    const write = srmAccessCheck(low, mediumObject, WRITE);
    expect(write.granted).toBe(false);
    expect(write.mandatoryDenied).toBe(true);
    expect(write.reason).toBe('mandatory-integrity');
    // NoWriteUp does not block reading down-labelled data.
    expect(srmAccessCheck(low, mediumObject, READ).granted).toBe(true);
    // Even the owner cannot write DACL above its label.
    const owned = descriptor([], { ownerSid: alice, integrityRid: 12288 });
    expect(srmAccessCheck(low, owned, WRITE_DAC).granted).toBe(false);
    expect(srmAccessCheck(low, owned, READ_CONTROL).granted).toBe(true);
    // NoReadUp / NoExecuteUp policies block their classes only.
    const noRead = descriptor([allow(alice, READ | WRITE)], { integrityPolicy: 0x2 });
    expect(srmAccessCheck(low, noRead, READ).granted).toBe(false);
    expect(srmAccessCheck(low, noRead, WRITE).granted).toBe(true);
  });

  it('owner implicit READ_CONTROL/WRITE_DAC, empty DACL denies, NULL DACL grants', () => {
    const subject = subjectFromSids({ userSid: alice, enabledSids: [alice] });
    const owned = descriptor([], { ownerSid: alice });
    expect(srmAccessCheck(subject, owned, READ_CONTROL | WRITE_DAC).granted).toBe(true);
    expect(srmAccessCheck(subject, owned, READ).granted).toBe(false);
    expect(srmAccessCheck(subject, descriptor(null), READ | WRITE).granted).toBe(true);
    const other = subjectFromSids({ userSid: bob, enabledSids: [bob] });
    expect(srmAccessCheck(other, owned, READ_CONTROL).granted).toBe(false);
  });

  it('privilege override grants only as a fallback and reports actual use', () => {
    const backup = [{ name: 'SeBackupPrivilege', mask: READ }];
    const withPrivilege = subjectFromSids({ userSid: alice, enabledSids: [alice],
      privileges: [{ name: 'SeBackupPrivilege',
        attributes: Privilege.SE_PRIVILEGE_ENABLED }] });
    const deniedByDacl = descriptor([deny(alice, READ)]);
    const used = srmAccessCheck(withPrivilege, deniedByDacl, READ,
      { privilegeOverrides: backup });
    expect(used.granted).toBe(true);
    expect(used.privilegesUsed).toEqual(['SeBackupPrivilege']);
    // DACL already grants: the privilege was not used, so not reported.
    const notNeeded = srmAccessCheck(withPrivilege, descriptor([allow(alice, READ)]), READ,
      { privilegeOverrides: backup });
    expect(notNeeded.granted).toBe(true);
    expect(notNeeded.privilegesUsed).toEqual([]);
    // Held but disabled does not grant.
    const disabled = subjectFromSids({ userSid: alice, enabledSids: [alice],
      privileges: [{ name: 'SeBackupPrivilege', attributes: 0 }] });
    expect(srmAccessCheck(disabled, deniedByDacl, READ,
      { privilegeOverrides: backup }).granted).toBe(false);
  });

  it('MAXIMUM_ALLOWED accumulates allows and blocks only ungranted deny bits', () => {
    const subject = subjectFromSids({ userSid: alice, enabledSids: [alice, readers] });
    const decision = srmAccessCheck(subject,
      descriptor([allow(readers, READ), deny(alice, WRITE)]), 0x02000000,
      { order: 'stored' });
    expect(decision.granted).toBe(true);
    expect(decision.grantedMask & READ).toBe(READ);
    expect(decision.grantedMask & WRITE).toBe(0);
  });

  it('marks SE_PRIVILEGE_USED_FOR_ACCESS on the real token through the desktop entry', () => {
    const scope = { labId: 'lab', machineId: 'server' };
    const manager = new TokenManager();
    const seed = makeLogonToken({ logonId: '0x77', principalSid: alice,
      tokenSids: [admins, 'S-1-5-32-545'], logonType: 'Interactive',
      local: true, sessionId: 1 }, {});
    // Full (elevated) token: Administrators enabled, SeBackupPrivilege held.
    const id = manager.create(scope, seed.linked ?? seed.current);
    const handle = manager.openTrusted(scope, id,
      Access.TOKEN_QUERY | Access.TOKEN_ADJUST_PRIVILEGES);
    const before = manager.query(scope, handle).privileges
      .find(privilege => privilege.name === 'SeBackupPrivilege');
    expect(before).toBeTruthy();
    manager.adjustPrivileges(scope, handle,
      [{ name: 'SeBackupPrivilege', attributes: Privilege.SE_PRIVILEGE_ENABLED }]);
    const marked = manager.markPrivilegesUsed(scope, handle, ['SeBackupPrivilege']);
    expect(marked).toEqual(['SeBackupPrivilege']);
    const after = manager.query(scope, handle).privileges
      .find(privilege => privilege.name === 'SeBackupPrivilege');
    expect(after!.attributes & Privilege.SE_PRIVILEGE_USED_FOR_ACCESS).toBeTruthy();
    expect(after!.attributes & Privilege.SE_PRIVILEGE_ENABLED).toBeTruthy();
    // A disabled privilege is never marked.
    manager.adjustPrivileges(scope, handle,
      [{ name: 'SeRestorePrivilege', attributes: 0 }]);
    expect(manager.markPrivilegesUsed(scope, handle, ['SeRestorePrivilege'])).toEqual([]);
  });

  it('desktop SRM entry rejects forged projections and evaluates issued tokens', async () => {
    const lsass = new LsassSessionEngine();
    const machine = new MachineKernel({ id: 'server', kind: 'windows-server',
      osProfileId: 'windows-server-2025', computerName: 'SERVER' });
    const access = desktopTokenAccess(lsass, 'lab', machine);
    const forged = { principalSid: alice, tokenSids: [alice, admins], denyOnlySids: [] };
    const denied = access.accessCheck(forged, descriptor([allow(admins, READ)]), READ);
    expect(denied.granted).toBe(false);
    expect(denied.code).toBe('InvalidToken');
    const system = access.wellKnown('SYSTEM');
    expect(system).toBeTruthy();
    const granted = access.accessCheck(system!,
      descriptor([allow('S-1-5-18', READ)]), READ);
    expect(granted.granted).toBe(true);
    access.dispose();
  });

  it('group attributes from a real token drive the check (filtered admin)', () => {
    const subject = subjectFromSids({ userSid: alice, groups: [
      { sid: admins, attributes: Group.SE_GROUP_USE_FOR_DENY_ONLY },
      { sid: readers, attributes: Group.SE_GROUP_ENABLED_BY_DEFAULT }
    ] });
    expect(srmAccessCheck(subject, descriptor([allow(admins, READ)]), READ).granted).toBe(false);
    expect(srmAccessCheck(subject, descriptor([allow(readers, READ)]), READ).granted).toBe(false);
  });
});

describe('SRM checkpoints: registry and service objects', () => {
  it('registry: deny-only admins cannot write, Low token is NoWriteUp-blocked', () => {
    const sd = { owner: admins, protected: true, aces: [
      { sid: admins, type: 'allow' as const, rights: ['FullControl'] },
      { sid: 'S-1-5-32-545', type: 'allow' as const, rights: ['ReadKey'] }
    ] };
    const filtered = { principalSid: alice,
      tokenSids: [alice, admins, 'S-1-5-32-545'], denyOnlySids: [admins],
      groups: [{ sid: admins, attributes: Group.SE_GROUP_USE_FOR_DENY_ONLY },
        { sid: 'S-1-5-32-545', attributes: Group.SE_GROUP_ENABLED }],
      integrityRid: 8192 };
    expect(grantAccess(sd, filtered, RIGHTS.QueryValues)).toBe(RIGHTS.QueryValues);
    expect(() => grantAccess(sd, filtered, RIGHTS.SetValue)).toThrow('Access is denied');
    const low = { ...filtered, denyOnlySids: [], integrityRid: 4096,
      groups: [{ sid: admins, attributes: Group.SE_GROUP_ENABLED }] };
    expect(() => grantAccess(sd, low, RIGHTS.SetValue)).toThrow('Access is denied');
    expect(grantAccess(sd, low, RIGHTS.QueryValues)).toBe(RIGHTS.QueryValues);
    // Disabled group in the token grants nothing.
    const disabled = { ...filtered, denyOnlySids: [],
      groups: [{ sid: admins, attributes: Group.SE_GROUP_ENABLED_BY_DEFAULT }] };
    expect(() => grantAccess(sd, disabled, RIGHTS.SetValue)).toThrow('Access is denied');
  });

  it('service: filtered admin cannot start, elevated can, Low cannot', () => {
    const manager = new ServiceManager('server',
      { bind() {}, unbindByService() {} } as never,
      { emit() {} } as never);
    manager.register({ name: 'Demo', displayName: 'Demo',
      defaultStartupType: 'manual' });
    const filtered = { principalSid: alice,
      tokenSids: [alice, admins, 'S-1-5-32-545'], denyOnlySids: [admins],
      groups: [{ sid: admins, attributes: Group.SE_GROUP_USE_FOR_DENY_ONLY },
        { sid: 'S-1-5-32-545', attributes: Group.SE_GROUP_ENABLED }],
      integrityRid: 8192 };
    expect(manager.accessCheck('Demo', 'queryStatus', filtered)).toBe(true);
    expect(manager.accessCheck('Demo', 'start', filtered)).toBe(false);
    const elevated = { ...filtered, denyOnlySids: [], integrityRid: 12288,
      groups: [{ sid: admins, attributes: Group.SE_GROUP_ENABLED }] };
    expect(manager.accessCheck('Demo', 'start', elevated)).toBe(true);
    const low = { ...elevated, integrityRid: 4096 };
    expect(manager.accessCheck('Demo', 'start', low)).toBe(false);
    expect(manager.accessCheck('Demo', 'queryStatus', low)).toBe(true);
  });
});
