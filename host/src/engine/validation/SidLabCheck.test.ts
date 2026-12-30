import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SID_LAB } from '../../labs/presets/windows-sid';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const ANNA_SID = `${MACHINE_SID}-1003`;

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_SID_LAB);
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid: MACHINE_SID,
    nextRid: 1005,
    users: {
      labadmin: { id: 'u-1002', name: 'labadmin', sid: `${MACHINE_SID}-1002`, enabled: true, passwordNeverExpires: true },
      alice: { id: 'u-1003', name: 'alice', sid: ANNA_SID, enabled: true, passwordNeverExpires: true },
      bob: { id: 'u-1004', name: 'bob', sid: `${MACHINE_SID}-1004`, enabled: true, passwordNeverExpires: true }
    },
    groups: {}
  };
  const world = new LabWorld({ id: 'sid-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const setFolderAces = (aces: Array<Record<string, unknown>>) => machine.setExtensionState('os.fs', {
    drives: { C: { type: 'dir', name: '', children: {
      'winlab-sid': { type: 'dir', name: 'WinLab-SID', children: {},
        security: { owner: `${MACHINE_SID}-1002`, protected: true, aces } }
    } } }
  });
  const task = (id: string) => WINDOWS_SID_LAB.tasks.find(candidate => candidate.id === id)!;
  const run = (id: string) => evaluateCheckRule(task(id).check, { lab, world, capabilities: ['local-sam'] });
  return { lab, setFolderAces, run };
}

describe('SID lab check (Lab 02)', () => {
  it('rename keeps the SID, DACL grants the renamed account, rename back still matches', async () => {
    const { lab, setFolderAces, run } = setup();
    const sam = lab.runtimeState.machines['ws-01'].localSam!;
    // Before the rename the Task 5 checkpoint must not pass.
    expect((await run('rename-keeps-sid')).passed).toBe(false);

    sam.users.anna = { ...sam.users.alice, name: 'anna' };
    delete sam.users.alice;
    expect((await run('rename-keeps-sid')).passed).toBe(true);

    setFolderAces([
      { sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
      { sid: 'S-1-5-18', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
      { sid: ANNA_SID, type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }
    ]);
    expect((await run('acl-stores-sid')).passed).toBe(true);

    sam.users.alice = { ...sam.users.anna, name: 'alice' };
    delete sam.users.anna;
    expect((await run('rename-back-keeps-access')).passed).toBe(true);
  });

  it('delete+recreate changes the SID and leaves the stale ACE; Users grant then passes', async () => {
    const { lab, setFolderAces, run } = setup();
    const sam = lab.runtimeState.machines['ws-01'].localSam!;
    setFolderAces([
      { sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
      { sid: ANNA_SID, type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }
    ]);
    // Same account still exists: not a recreation.
    expect((await run('recreate-same-name')).passed).toBe(false);

    sam.users.alice = { ...sam.users.alice, id: 'u-1005', sid: `${MACHINE_SID}-1005` };
    expect((await run('recreate-same-name')).passed).toBe(true);
    expect((await run('group-sid-token')).passed).toBe(false);

    setFolderAces([
      { sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
      { sid: ANNA_SID, type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false },
      { sid: 'S-1-5-32-545', type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }
    ]);
    expect((await run('group-sid-token')).passed).toBe(true);
  });
});
