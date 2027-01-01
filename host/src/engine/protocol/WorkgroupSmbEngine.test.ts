import { describe, expect, it } from 'vitest';
import { WorkgroupSmbEngine, type SmbRequest } from './WorkgroupSmbEngine';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import type { LabWorld } from '../world/LabWorld';
import type { MachineKernel } from '../machine/MachineKernel';
import type { MachineSamEngine } from '../machine/MachineSamEngine';

/**
 * Host SMB session-setup audit events (4624/4625/4672/4776) against
 * a real LsassSessionEngine, so the token whose privileges decide
 * 4672 is the token the logon factory actually issues (including
 * Remote-UAC filtering of a local administrator over the network).
 */
const LOGON_GUID = '0CCE9215-69AE-11D9-BED3-505054503030';
const SPECIAL_GUID = '0CCE921B-69AE-11D9-BED3-505054503030';
const CREDVAL_GUID = '0CCE923F-69AE-11D9-BED3-505054503030';
const MACHINE_SID = 'S-1-5-21-100-200-300';

interface Entry {
  id: number; level?: string; task?: string; message?: string;
  data?: Record<string, string>;
}
interface EventsState {
  nextRecord: number;
  auditPolicy?: Record<string, number>;
  auditSubcategories?: Record<string, number>;
  logs: { Security: Entry[] };
}

const principals: Record<string, { name: string; sid: string; tokenSids: string[] }> = {
  administrator: { name: 'Administrator', sid: `${MACHINE_SID}-500`,
    tokenSids: [`${MACHINE_SID}-500`, 'S-1-5-32-544', 'S-1-5-32-545'] },
  labadmin: { name: 'LabAdmin', sid: `${MACHINE_SID}-1001`,
    tokenSids: [`${MACHINE_SID}-1001`, 'S-1-5-32-544', 'S-1-5-32-545'] },
  backupop: { name: 'BackupOp', sid: `${MACHINE_SID}-1002`,
    tokenSids: [`${MACHINE_SID}-1002`, 'S-1-5-32-551', 'S-1-5-32-545'] },
  alice: { name: 'Alice', sid: `${MACHINE_SID}-1003`,
    tokenSids: [`${MACHINE_SID}-1003`, 'S-1-5-32-545'] }
};
const failures: Record<string, { code: string; accountExists: boolean }> = {
  ghost: { code: 'INVALID_CREDENTIALS', accountExists: false },
  alice: { code: 'INVALID_CREDENTIALS', accountExists: true },
  carol: { code: 'ACCOUNT_DISABLED', accountExists: true },
  dave: { code: 'ACCOUNT_LOCKED', accountExists: true },
  erin: { code: 'PASSWORD_EXPIRED', accountExists: true },
  frank: { code: 'PASSWORD_MUST_CHANGE', accountExists: true }
};

function setup(events: Partial<EventsState>) {
  const state: EventsState = {
    nextRecord: 1, logs: { Security: [] }, ...events
  };
  const extensions = new Map<string, unknown>([['os.events', state]]);
  const volatiles = new Map<string, unknown>();
  let handler: ((packet: unknown) => Promise<unknown>) | null = null;
  const server = {
    id: 'server01',
    identity: { computerName: 'SERVER01' },
    services: { get: () => ({ status: 'running' }) },
    ports: {
      list: () => [],
      bind: (_binding: unknown, fn: typeof handler) => { handler = fn; },
      unbind: () => {}
    },
    getExtensionState: (key: string) => extensions.get(key),
    setExtensionState: (key: string, value: unknown) =>
      extensions.set(key, value),
    getVolatile: (key: string) => volatiles.get(key),
    setVolatile: (key: string, value: unknown) => volatiles.set(key, value)
  } as unknown as MachineKernel;
  const world = {
    getMachine: (id: string) => id === 'ws01'
      ? { identity: { computerName: 'WS01' } } : server
  } as unknown as LabWorld;
  const sam = {
    verifyPrincipal: async (_lab: string, _machine: string,
      username: string, password: string) => {
      const key = username.toLowerCase();
      if (password === 'correct' && principals[key])
        return { ok: true as const,
          principal: { ...principals[key], domain: 'SERVER01',
            isAdmin: principals[key].tokenSids.includes('S-1-5-32-544') } };
      const failure = failures[key]
        ?? { code: 'INVALID_CREDENTIALS', accountExists: !!principals[key] };
      return { ok: false as const, ...failure, message: 'denied' };
    }
  } as unknown as MachineSamEngine;
  const engine = new WorkgroupSmbEngine(
    world, 'windows-logon-audit', sam, new LsassSessionEngine());
  engine.attachServer(server);
  const sessionSetup = async (username: string, password = 'correct') => {
    const smb: SmbRequest = { command: 'session-setup', username, password };
    return handler!({ srcMachineId: 'ws01', srcIp: '192.168.50.20',
      payload: { smb } }) as Promise<{ ok: boolean }>;
  };
  return { state, sessionSetup,
    eventsOf: (id: number) => state.logs.Security.filter(e => e.id === id) };
}

const audited = (special: number | null) => ({
  auditSubcategories: {
    [LOGON_GUID]: 3, [CREDVAL_GUID]: 3,
    ...(special === null ? {} : { [SPECIAL_GUID]: special })
  }
});

describe('WorkgroupSmbEngine 4672 (special logon)', () => {
  it('built-in Administrator network logon writes 4672 correlated with 4624', async () => {
    const { sessionSetup, eventsOf } = setup(audited(1));
    expect((await sessionSetup('Administrator')).ok).toBe(true);
    const logon = eventsOf(4624)[0];
    const special = eventsOf(4672);
    expect(special).toHaveLength(1);
    expect(special[0].level).toBe('Audit Success');
    expect(special[0].task).toBe('Special Logon');
    expect(special[0].data).toMatchObject({
      SubjectUserName: 'Administrator',
      SubjectUserSid: `${MACHINE_SID}-500`,
      SubjectDomainName: 'SERVER01',
      SubjectLogonId: logon.data!.TargetLogonId
    });
    expect(special[0].data!.PrivilegeList).toContain('SeDebugPrivilege');
    expect(special[0].data!.PrivilegeList).toContain('SeBackupPrivilege');
    // Non-sensitive privileges are not listed.
    expect(special[0].data!.PrivilegeList)
      .not.toContain('SeChangeNotifyPrivilege');
    expect(special[0].message)
      .toContain('Special privileges assigned to new logon.');
    // 4672 has no logon type / source address fields on Windows.
    expect(special[0].data).not.toHaveProperty('LogonType');
    expect(special[0].data).not.toHaveProperty('IpAddress');
  });

  it('Remote-UAC-filtered local admin and standard user write no 4672', async () => {
    const { sessionSetup, eventsOf } = setup(audited(1));
    // LabAdmin is in Administrators, but the network token is
    // filtered (Administrators deny-only): no sensitive privileges
    // are actually assigned, so no 4672 despite the group.
    expect((await sessionSetup('LabAdmin')).ok).toBe(true);
    expect((await sessionSetup('Alice')).ok).toBe(true);
    expect(eventsOf(4624)).toHaveLength(2);
    expect(eventsOf(4672)).toHaveLength(0);
  });

  it('Backup Operators member writes 4672 with only its real privileges', async () => {
    const { sessionSetup, eventsOf } = setup(audited(1));
    expect((await sessionSetup('BackupOp')).ok).toBe(true);
    const special = eventsOf(4672);
    expect(special).toHaveLength(1);
    expect(special[0].data!.PrivilegeList).toContain('SeBackupPrivilege');
    expect(special[0].data!.PrivilegeList).toContain('SeRestorePrivilege');
    expect(special[0].data!.PrivilegeList).not.toContain('SeDebugPrivilege');
  });

  it('4672 is gated by Audit Special Logon success', async () => {
    for (const special of [0, 2, null] as const) {
      const { sessionSetup, eventsOf } = setup(audited(special));
      expect((await sessionSetup('Administrator')).ok).toBe(true);
      expect(eventsOf(4624), `special=${special}`).toHaveLength(1);
      expect(eventsOf(4672), `special=${special}`).toHaveLength(0);
    }
    // Legacy category success enables it when no subcategory is set.
    const legacy = setup({ auditPolicy: { AuditLogonEvents: 1 } });
    expect((await legacy.sessionSetup('Administrator')).ok).toBe(true);
    expect(legacy.eventsOf(4672)).toHaveLength(1);
  });
});

describe('WorkgroupSmbEngine 4625 SubStatus', () => {
  it('distinguishes unknown user, bad password, disabled, locked, expired, must-change', async () => {
    const { sessionSetup, eventsOf } = setup(audited(1));
    for (const user of ['ghost', 'alice', 'carol', 'dave', 'erin', 'frank'])
      expect((await sessionSetup(user, 'wrong')).ok).toBe(false);
    const byUser = new Map(eventsOf(4625)
      .map(e => [e.data!.TargetUserName, e]));
    const sub = (user: string) => byUser.get(user)!.data!.SubStatus;
    expect(sub('ghost')).toBe('0xC0000064');
    expect(sub('alice')).toBe('0xC000006A');
    expect(sub('carol')).toBe('0xC0000072');
    expect(sub('dave')).toBe('0xC0000234');
    expect(sub('erin')).toBe('0xC0000071');
    expect(sub('frank')).toBe('0xC0000224');
    for (const e of eventsOf(4625)) {
      expect(e.data!.Status).toBe('0xC000006D');
      expect(e.data!.TargetLogonId).toBe('0x0');
      expect(e.message).toContain(`Sub Status:\t\t${e.data!.SubStatus}`);
    }
    // 4776 Error Code carries the same specific NTSTATUS.
    const cred = new Map(eventsOf(4776)
      .map(e => [e.data!.TargetUserName, e.data!.Status]));
    expect(cred.get('ghost')).toBe('0xC0000064');
    expect(cred.get('carol')).toBe('0xC0000072');
    expect(eventsOf(4672)).toHaveLength(0);
  });
});
