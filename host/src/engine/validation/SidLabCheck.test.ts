import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SID_LAB } from '../../labs/presets/windows-sid';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const ADMIN_SID = `${MACHINE_SID}-1002`;
const ALICE_SID = `${MACHINE_SID}-1003`;
const BOB_SID = `${MACHINE_SID}-1004`;
const NEW_ALICE_SID = `${MACHINE_SID}-1005`;
const NOTE = 'C:\\WinLab-SID\\note.txt';

type Ace = Record<string, unknown>;
const ace = (sid: string, rights: string): Ace =>
  ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_SID_LAB);
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid: MACHINE_SID,
    nextRid: 1005,
    users: {
      administrator: { id: 'u-500', name: 'Administrator', sid: `${MACHINE_SID}-500`, enabled: false, passwordNeverExpires: true },
      labadmin: { id: 'u-1002', name: 'labadmin', sid: ADMIN_SID, enabled: true, passwordNeverExpires: true },
      alice: { id: 'u-1003', name: 'alice', sid: ALICE_SID, enabled: true, passwordNeverExpires: true },
      bob: { id: 'u-1004', name: 'bob', sid: BOB_SID, enabled: true, passwordNeverExpires: true }
    },
    groups: {
      administrators: { id: 'g-544', name: 'Administrators', sid: 'S-1-5-32-544', builtin: true, members: [ADMIN_SID] },
      users: { id: 'g-545', name: 'Users', sid: 'S-1-5-32-545', builtin: true, members: [ALICE_SID, BOB_SID] }
    }
  } as never;
  const world = new LabWorld({ id: 'sid-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const state = {
    aces: [] as Ace[],
    answers: null as string | null,
    investigation: null as string | null,
    samAudit: [] as Array<Record<string, unknown>>,
    fileOps: [] as Array<Record<string, unknown>>
  };
  const publish = () => {
    const labadminChildren: Record<string, unknown> = {};
    if (state.answers != null) {
      labadminChildren['lab02-answers.txt'] = { type: 'file', name: 'lab02-answers.txt', content: state.answers };
    }
    if (state.investigation != null) {
      labadminChildren['investigation.txt'] = { type: 'file', name: 'investigation.txt', content: state.investigation };
    }
    machine.setExtensionState('os.fs', {
      drives: { C: { type: 'dir', name: '', children: {
        'winlab-sid': { type: 'dir', name: 'WinLab-SID',
          security: { owner: ADMIN_SID, protected: true, aces: state.aces },
          children: { 'note.txt': { type: 'file', name: 'note.txt', content: 'SID lab\r\n' } } },
        users: { type: 'dir', name: 'Users', children: {
          labadmin: { type: 'dir', name: 'labadmin', children: labadminChildren }
        } }
      } } }
    });
    machine.setVolatile('lab.sam', { audit: state.samAudit });
    machine.setVolatile('lab.fileOps', { audit: state.fileOps });
  };
  publish();
  const task = (id: string) => WINDOWS_SID_LAB.tasks.find(candidate => candidate.id === id)!;
  const run = (id: string) => evaluateCheckRule(task(id).check, { lab, world, capabilities: ['local-sam'] });
  const sam = () => lab.runtimeState.machines['ws-01'].localSam!;
  return { lab, state, publish, run, sam };
}

const readOp = (principalName: string, principalSid: string, ok: boolean) =>
  ({ action: 'read', detail: NOTE, ok, principalName, principalSid });

describe('SID lab check (Lab 02)', () => {
  it('observation tasks need recorded concrete SID values', async () => {
    const { state, publish, run } = setup();
    for (const id of ['account-name-to-sid', 'sid-structure', 'compare-local-accounts',
      'builtin-identities', 'local-vs-domain-sid']) {
      expect((await run(id)).passed, id).toBe(false);
    }
    state.answers = [
      `T1 WS01\\labadmin ${ADMIN_SID}`,
      `T2 Revision 1 Authority 5 AccountDomainSid ${MACHINE_SID} RID 1002`,
      `T3 alice ${ALICE_SID} bob ${BOB_SID} AccountDomainSid ${MACHINE_SID}`,
      `T4 Administrator ${MACHINE_SID}-500 Administrators S-1-5-32-544`,
      'T10 WS01\\alice CLIENT01\\alice CORP\\alice 不是同一主体，RID 相同也不等价'
    ].join('\r\n');
    publish();
    for (const id of ['account-name-to-sid', 'sid-structure', 'compare-local-accounts',
      'builtin-identities', 'local-vs-domain-sid']) {
      expect((await run(id)).passed, id).toBe(true);
    }
  });

  it('rename keeps the SID, DACL grants the renamed account, rename back still matches', async () => {
    const { state, publish, run, sam } = setup();
    expect((await run('rename-keeps-sid')).passed).toBe(false);

    // Bypass: delete alice and create a fresh anna with a new SID.
    sam().users.anna = { id: 'u-1005', name: 'anna', sid: NEW_ALICE_SID, enabled: true, passwordNeverExpires: true } as never;
    delete sam().users.alice;
    state.samAudit = [
      { action: 'sam-user.delete', detail: 'alice', ok: true, targetSid: ALICE_SID },
      { action: 'sam-user.create', detail: 'anna', ok: true, targetSid: NEW_ALICE_SID }
    ];
    publish();
    expect((await run('rename-keeps-sid')).passed).toBe(false);

    // Real rename: same SID, recorded rename.
    sam().users.anna = { id: 'u-1003', name: 'anna', sid: ALICE_SID, enabled: true, passwordNeverExpires: true } as never;
    state.samAudit = [{ action: 'sam-user.rename', detail: 'alice -> anna', ok: true, targetSid: ALICE_SID }];
    publish();
    expect((await run('rename-keeps-sid')).passed).toBe(true);

    // Full control instead of RX must not pass Task 6.
    state.aces = [ace('S-1-5-32-544', 'F'), ace('S-1-5-18', 'F'), ace(ALICE_SID, 'F')];
    publish();
    expect((await run('acl-stores-sid')).passed).toBe(false);
    state.aces = [ace('S-1-5-32-544', 'F'), ace('S-1-5-18', 'F'), ace(ALICE_SID, 'RX')];
    publish();
    expect((await run('acl-stores-sid')).passed).toBe(true);

    // Rename back without actually reading as anna/alice must not pass.
    sam().users.alice = { ...sam().users.anna, name: 'alice' };
    delete sam().users.anna;
    state.samAudit.push({ action: 'sam-user.rename', detail: 'anna -> alice', ok: true, targetSid: ALICE_SID });
    publish();
    expect((await run('rename-back-keeps-access')).passed).toBe(false);
    state.fileOps = [readOp('anna', ALICE_SID, true), readOp('alice', ALICE_SID, true)];
    publish();
    expect((await run('rename-back-keeps-access')).passed).toBe(true);
  });

  it('delete+recreate changes the SID and leaves the stale ACE; Users grant then passes', async () => {
    const { state, publish, run, sam } = setup();
    state.aces = [ace('S-1-5-32-544', 'F'), ace('S-1-5-18', 'F'), ace(ALICE_SID, 'RX')];
    publish();
    expect((await run('recreate-same-name')).passed).toBe(false);

    // Bypass: stale ACE from a temporary account, alice never deleted.
    sam().users.alice = { id: 'u-1005', name: 'alice', sid: NEW_ALICE_SID, enabled: true, passwordNeverExpires: true } as never;
    sam().groups.users.members = [NEW_ALICE_SID, BOB_SID];
    state.samAudit = [
      { action: 'sam-user.delete', detail: 'temp', ok: true, targetSid: ALICE_SID },
      { action: 'sam-user.create', detail: 'alice', ok: true, targetSid: NEW_ALICE_SID }
    ];
    state.fileOps = [readOp('alice', NEW_ALICE_SID, false)];
    publish();
    expect((await run('recreate-same-name')).passed).toBe(false);

    // Real delete + recreate of alice.
    state.samAudit = [
      { action: 'sam-user.delete', detail: 'alice', ok: true, targetSid: ALICE_SID },
      { action: 'sam-user.create', detail: 'alice', ok: true, targetSid: NEW_ALICE_SID }
    ];
    publish();
    expect((await run('recreate-same-name')).passed).toBe(true);
    expect((await run('group-sid-token')).passed).toBe(false);

    state.aces = [...state.aces, ace('S-1-5-32-545', 'RX')];
    publish();
    expect((await run('group-sid-token')).passed).toBe(false);
    state.fileOps.push(readOp('alice', NEW_ALICE_SID, true));
    publish();
    expect((await run('group-sid-token')).passed).toBe(true);

    expect((await run('exercise-access-failure')).passed).toBe(false);
    state.investigation = 'checked the folder, looks fine';
    publish();
    expect((await run('exercise-access-failure')).passed).toBe(false);
    state.investigation = [
      `Stale ACE SID: ${ALICE_SID} (deleted alice)`,
      `New alice SID: ${NEW_ALICE_SID}`,
      'Access now comes from BUILTIN\\Users S-1-5-32-545 RX.',
      'Recommendation: grant a dedicated business group instead of all Users.'
    ].join('\r\n');
    publish();
    expect((await run('exercise-access-failure')).passed).toBe(true);
  });
});
