import { describe, expect, it } from 'vitest';
import { MachineEventBus } from './MachineEventBus';
import { PortBindingTable } from './PortBindingTable';
import {
  ServiceManager, formatServiceSddl, parseServiceSddl,
  type ServiceCaller
} from './ServiceManager';

/* Service-object security: the descriptor (owner + DACL) is host SCM
 * state, mutable through sdset, persisted, and checked through the
 * SRM for every operation (query/start/stop/config/sdshow/sdset),
 * with the access check before any state error. */

const ALICE_SID = 'S-1-5-21-1-2-3-1003';
const ADMIN_SID = 'S-1-5-21-1-2-3-1002';
const alice: ServiceCaller = {
  principalSid: ALICE_SID,
  tokenSids: [ALICE_SID, 'S-1-5-32-545', 'S-1-5-11']
};
const admin: ServiceCaller = {
  principalSid: ADMIN_SID,
  tokenSids: [ADMIN_SID, 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11']
};
const filteredAdmin: ServiceCaller = { ...admin, denyOnlySids: ['S-1-5-32-544'] };

const DEFAULT_SDDL = 'O:BAG:BAD:'
  + '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
  + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
  + '(A;;CCLCSWLOCRRC;;;BU)'
  + '(A;;CCLCSWLOCRRC;;;AU)';

function makeManager(): ServiceManager {
  const events = new MachineEventBus();
  const services = new ServiceManager('ws01', new PortBindingTable('ws01', events), events);
  services.register({ name: 'Demo', displayName: 'Demo', defaultStartupType: 'manual',
    logonAccount: 'Local Service', binaryPath: 'C:\\WinLab\\Service\\Demo.exe' });
  return services;
}

describe('service-object security descriptor', () => {
  it('renders the default descriptor as canonical service SDDL', () => {
    const services = makeManager();
    expect(services.getSecurityDescriptor('Demo', alice).sddl).toBe(DEFAULT_SDDL);
    expect(services.get('Demo')?.securityDescriptor.ownerSid).toBe('S-1-5-32-544');
  });

  it('denies sdset without WRITE_DAC and leaves the descriptor unchanged', () => {
    const services = makeManager();
    const attempt = 'D:(A;;GA;;;BU)';
    expect(() => services.setSecurityDescriptor('Demo', attempt, alice))
      .toThrowError(expect.objectContaining({ code: 5 }));
    // Filtered administrator: Administrators is deny-only, so no
    // WRITE_DAC and no owner-group implicit right either.
    expect(() => services.setSecurityDescriptor('Demo', attempt, filteredAdmin))
      .toThrowError(expect.objectContaining({ code: 5 }));
    expect(services.getSecurityDescriptor('Demo', admin).sddl).toBe(DEFAULT_SDDL);
    expect(services.auditEntries().filter(e => e.action === 'sdset' && !e.ok && e.code === 5))
      .toHaveLength(2);
  });

  it('round-trips sdset -> sdshow, canonicalising deny ACEs first', () => {
    const services = makeManager();
    // Allow ACE written before the deny ACE: stored canonical order
    // puts the explicit deny first, and re-setting the shown SDDL
    // is a fixed point.
    const input = 'O:BAG:BAD:'
      + '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
      + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
      + '(A;;CCLCSWLOCRRCRP;;;BU)'
      + `(D;;RP;;;${ALICE_SID})`;
    const expected = 'O:BAG:BAD:'
      + `(D;;RP;;;${ALICE_SID})`
      + '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
      + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
      + '(A;;CCLCSWRPLOCRRC;;;BU)';
    expect(services.setSecurityDescriptor('Demo', input, admin).sddl).toBe(expected);
    expect(services.getSecurityDescriptor('Demo', admin).sddl).toBe(expected);
    expect(services.setSecurityDescriptor('Demo', expected, admin).sddl).toBe(expected);
    // The deny ACE is effective, not just stored: alice may query
    // (BU allow) but the explicit deny blocks SERVICE_START.
    expect(services.queryStatus('Demo', alice).name).toBe('Demo');
    return expect(services.start('Demo', { caller: alice }))
      .rejects.toMatchObject({ code: 5 });
  });

  it('round-trips owner and group, and owner implicit rights apply', () => {
    const services = makeManager();
    const sddl = 'O:SYG:BUD:(A;;CCLCSWLOCRRC;;;BU)';
    expect(services.setSecurityDescriptor('Demo', sddl, admin).sddl).toBe(sddl);
    expect(services.getSecurityDescriptor('Demo', admin).descriptor.ownerSid)
      .toBe('S-1-5-18');
    // SYSTEM is now the owner: READ_CONTROL/WRITE_DAC are implicit
    // even though no ACE grants SYSTEM anything.
    const system: ServiceCaller = { principalSid: 'S-1-5-18', tokenSids: ['S-1-5-18'] };
    expect(services.getSecurityDescriptor('Demo', system).sddl).toBe(sddl);
    // Owner implicit rights are READ_CONTROL/WRITE_DAC only, so the
    // owner restores the DACL; changing the owner back needs
    // WRITE_OWNER, which the restored BA ACE then grants admin.
    const defaultDacl = DEFAULT_SDDL.slice(DEFAULT_SDDL.indexOf('D:'));
    expect(services.setSecurityDescriptor('Demo', defaultDacl, system).sddl)
      .toBe('O:SYG:BU' + defaultDacl);
    expect(services.setSecurityDescriptor('Demo', DEFAULT_SDDL, admin).sddl)
      .toBe(DEFAULT_SDDL);
    // Changing the owner needs WRITE_OWNER, not just WRITE_DAC:
    // alice has neither, and a DACL-only grant of WD is not enough.
    services.setSecurityDescriptor('Demo',
      `D:(A;;CCDCLCSWRPWPDTLOCRSDRCWD;;;${ALICE_SID})(A;;GA;;;BA)`, admin);
    expect(() => services.setSecurityDescriptor('Demo', 'O:SY', alice))
      .toThrowError(expect.objectContaining({ code: 5 }));
  });

  it('rejects SACL and malformed SDDL explicitly, changing nothing', () => {
    const services = makeManager();
    const sacl = DEFAULT_SDDL + 'S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)';
    expect(() => services.setSecurityDescriptor('Demo', sacl, admin))
      .toThrowError(/SACL \(S:\) is not supported/);
    expect(() => services.setSecurityDescriptor('Demo', 'D:(A;;ZZ;;;BU)', admin))
      .toThrowError(expect.objectContaining({ code: 87 }));
    expect(() => services.setSecurityDescriptor('Demo', 'D:(A;;CC;;;XX)', admin))
      .toThrowError(expect.objectContaining({ code: 87 }));
    expect(() => services.setSecurityDescriptor('Demo', 'D:(A;CI;CC;;;BU)', admin))
      .toThrowError(/ACE flags/);
    expect(() => services.setSecurityDescriptor('Demo', 'D:AI(A;;CC;;;BU)', admin))
      .toThrowError(/DACL flags/);
    expect(() => services.setSecurityDescriptor('Demo', 'not-sddl', admin))
      .toThrowError(expect.objectContaining({ code: 87 }));
    expect(services.getSecurityDescriptor('Demo', admin).sddl).toBe(DEFAULT_SDDL);
  });

  it('expands generic SDDL rights through the service generic mapping', () => {
    const parsed = parseServiceSddl('D:(A;;GR;;;BU)(A;;GW;;;BA)(A;;GX;;;IU)(A;;GA;;;SY)');
    expect(formatServiceSddl({ ownerSid: 'S-1-5-32-544', groupSid: 'S-1-5-32-544',
      daclProtected: false, dacl: parsed.dacl ?? [] })).toBe(
      'O:BAG:BAD:(A;;CCLCSWLORC;;;BU)(A;;DCRC;;;BA)'
      + '(A;;RPWPDTCRRC;;;IU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)');
  });

  it('persists the descriptor across export/import and restart', async () => {
    const services = makeManager();
    const custom = 'O:SYG:BAD:P(D;;WP;;;BU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;BU)';
    services.setSecurityDescriptor('Demo', custom, admin);
    services.setStartupType('Demo', 'auto', { caller: admin });
    const saved = services.exportPersistentState();
    expect(saved['demo'].securityDescriptor?.ownerSid).toBe('S-1-5-18');

    // Restore order: configuration loads before services register.
    const events = new MachineEventBus();
    const restored = new ServiceManager('ws01', new PortBindingTable('ws01', events), events);
    restored.importPersistentState(JSON.parse(JSON.stringify(saved)));
    restored.register({ name: 'Demo', displayName: 'Demo', defaultStartupType: 'manual' });
    expect(restored.getSecurityDescriptor('Demo', admin).sddl).toBe(custom);
    expect(restored.get('Demo')?.startupType).toBe('auto');
    await restored.start('Demo', { caller: admin });
    await restored.stopAllServices();
    expect(restored.getSecurityDescriptor('Demo', admin).sddl).toBe(custom);

    // An older save without a descriptor means the plugin default,
    // and resetting to the default drops it from the export again.
    const legacy = makeManager();
    legacy.importPersistentState({ demo: { startupType: 'manual' } });
    expect(legacy.getSecurityDescriptor('Demo', admin).sddl).toBe(DEFAULT_SDDL);
    services.setSecurityDescriptor('Demo', DEFAULT_SDDL, admin);
    expect(services.exportPersistentState()['demo'].securityDescriptor).toBeUndefined();
  });

  it('checks SERVICE_QUERY_STATUS and SERVICE_QUERY_CONFIG on named queries', () => {
    const services = makeManager();
    expect(services.queryStatus('Demo', alice).name).toBe('Demo');
    expect(services.queryConfig('Demo', alice).name).toBe('Demo');
    // Remove BU/AU: alice loses both query rights (and READ_CONTROL).
    services.setSecurityDescriptor('Demo',
      'D:(A;;GA;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)', admin);
    expect(() => services.queryStatus('Demo', alice))
      .toThrowError(expect.objectContaining({ code: 5 }));
    expect(() => services.queryConfig('Demo', alice))
      .toThrowError(expect.objectContaining({ code: 5 }));
    expect(() => services.getSecurityDescriptor('Demo', alice))
      .toThrowError(expect.objectContaining({ code: 5 }));
    expect(services.queryStatus('Demo', admin).name).toBe('Demo');
    // Enumeration is SCM-level and still lists the service.
    expect(services.list().map(s => s.name)).toContain('Demo');
  });

  it('checks access before state errors', async () => {
    const services = makeManager();
    // Stopped: alice gets 5, not 1062; admin gets the state error.
    await expect(services.stop('Demo', { caller: alice })).rejects.toMatchObject({ code: 5 });
    await expect(services.stop('Demo', { caller: admin })).rejects.toMatchObject({ code: 1062 });
    // Disabled: alice gets 5, not 1058.
    services.setStartupType('Demo', 'disabled', { caller: admin });
    await expect(services.start('Demo', { caller: alice })).rejects.toMatchObject({ code: 5 });
    await expect(services.start('Demo', { caller: admin })).rejects.toMatchObject({ code: 1058 });
    services.setStartupType('Demo', 'manual', { caller: admin });
    // Running: alice gets 5, not 1056.
    await services.start('Demo', { caller: admin });
    await expect(services.start('Demo', { caller: alice })).rejects.toMatchObject({ code: 5 });
    await expect(services.start('Demo', { caller: admin })).rejects.toMatchObject({ code: 1056 });
    await services.stop('Demo', { caller: admin });
  });

  it('maps GENERIC_READ/WRITE/EXECUTE/ALL through the SRM service mapping', () => {
    const services = makeManager();
    const GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    const GENERIC_EXECUTE = 0x20000000, GENERIC_ALL = 0x10000000;
    // Real mapping: GR=QUERY_CONFIG|QUERY_STATUS|ENUMERATE|INTERROGATE
    // |READ_CONTROL, GW=CHANGE_CONFIG|READ_CONTROL,
    // GX=START|STOP|PAUSE_CONTINUE|USER_DEFINED|READ_CONTROL.
    expect(services.accessCheck('Demo', GENERIC_READ, alice)).toBe(true);
    expect(services.accessCheck('Demo', GENERIC_WRITE, alice)).toBe(false);
    expect(services.accessCheck('Demo', GENERIC_EXECUTE, alice)).toBe(false);
    expect(services.accessCheck('Demo', GENERIC_ALL, alice)).toBe(false);
    expect(services.accessCheck('Demo', GENERIC_READ, admin)).toBe(true);
    expect(services.accessCheck('Demo', GENERIC_WRITE, admin)).toBe(true);
    expect(services.accessCheck('Demo', GENERIC_EXECUTE, admin)).toBe(true);
    expect(services.accessCheck('Demo', GENERIC_ALL, admin)).toBe(true);
    expect(services.accessCheck('Demo', GENERIC_WRITE, filteredAdmin)).toBe(false);
  });

  it('owner-group implicit rights let an administrator recover a stripped DACL', () => {
    const services = makeManager();
    services.setSecurityDescriptor('Demo', 'D:(A;;CCLCSWLOCRRC;;;BU)', admin);
    // No ACE grants Administrators anything, but BA owns the object:
    // elevated admin still reads and rewrites the DACL, filtered
    // admin only reads it.
    expect(services.getSecurityDescriptor('Demo', admin).sddl)
      .toBe('O:BAG:BAD:(A;;CCLCSWLOCRRC;;;BU)');
    expect(services.getSecurityDescriptor('Demo', filteredAdmin).sddl)
      .toBe('O:BAG:BAD:(A;;CCLCSWLOCRRC;;;BU)');
    expect(() => services.setSecurityDescriptor('Demo', DEFAULT_SDDL, filteredAdmin))
      .toThrowError(expect.objectContaining({ code: 5 }));
    const defaultDacl = DEFAULT_SDDL.slice(DEFAULT_SDDL.indexOf('D:'));
    expect(services.setSecurityDescriptor('Demo', defaultDacl, admin).sddl)
      .toBe(DEFAULT_SDDL);
  });

  it('restart checks both rights before stopping anything', async () => {
    const services = makeManager();
    await services.start('Demo', { caller: admin });
    // Alice may stop but not start: restart must fail up front and
    // leave the service running.
    services.setSecurityDescriptor('Demo',
      `D:(A;;GA;;;BA)(A;;CCLCSWWPLOCRRC;;;${ALICE_SID})`, admin);
    await expect(services.restart('Demo', { caller: alice }))
      .rejects.toMatchObject({ code: 5 });
    expect(services.get('Demo')?.status).toBe('running');
    await services.stop('Demo', { caller: admin });
  });

  it('a Low-integrity token cannot rewrite the DACL (MIC NoWriteUp)', () => {
    const services = makeManager();
    const lowAdmin: ServiceCaller = { ...admin, integrityRid: 4096 };
    expect(() => services.setSecurityDescriptor('Demo', 'D:(A;;GA;;;BU)', lowAdmin))
      .toThrowError(expect.objectContaining({ code: 5 }));
    expect(services.queryStatus('Demo', lowAdmin).name).toBe('Demo');
  });
});
