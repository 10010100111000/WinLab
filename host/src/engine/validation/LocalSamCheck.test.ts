import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_USERS_GROUPS_LAB } from '../../labs/presets/windows-users-groups';
import { evaluateCheckRule } from './LabEvaluator';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { LabWorld } from '../world/LabWorld';

registerBuiltinPlugins(hostPlugins);

function labWithSam() {
  const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
  const machineSid = 'S-1-5-21-1-2-3';
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid,
    nextRid: 1002,
    users: {
      administrator: {
        id: 'sam-user-server-01-500', name: 'Administrator', sid: `${machineSid}-500`,
        enabled: true, passwordNeverExpires: true
      },
      alice: {
        id: 'sam-user-server-01-1000', name: 'alice', sid: `${machineSid}-1000`,
        enabled: true, passwordNeverExpires: true,
        fullName: 'Alice', description: 'Research employee', mustChange: false
      },
      guest: {
        id: 'sam-user-server-01-501', name: 'Guest', sid: `${machineSid}-501`,
        enabled: false, passwordNeverExpires: true
      },
      labadmin: {
        id: 'sam-user-server-01-1002', name: 'labadmin', sid: `${machineSid}-1002`,
        enabled: true, passwordNeverExpires: true
      }
    },
    groups: {
      administrators: {
        id: 'sam-group-server-01-544', name: 'Administrators', sid: 'S-1-5-32-544',
        builtIn: true, members: [`${machineSid}-1002`]
      },
      research: {
        id: 'sam-group-server-01-1001', name: 'Research', sid: `${machineSid}-1001`,
        builtIn: false, members: [`${machineSid}-1000`]
      }
    }
  };
  const world = new LabWorld({ id: 'local-sam-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
    users: { type: 'dir', name: 'Users', children: {
      labadmin: { type: 'dir', name: 'labadmin', children: {
        'lab01-answers.txt': { type: 'file', name: 'lab01-answers.txt', content:
          'T1 WS01 WS01\\labadmin\r\nT2 Administrator Guest labadmin\r\n'
          + 'T3 Guest disabled Account active No\r\nT4 Administrators Users\r\n'
          + 'T5 labadmin\r\nT10 S-1-5-32-544 deny only\r\n' }
      } }
    } }
  } } } });
  machine.setVolatile('lab.sam', { audit: [] });
  return { lab, world, machine };
}

describe('local SAM check (Lab 01)', () => {
  it('passes only when the real SAM state matches user, enabled state and group', async () => {
    const { lab, world, machine } = labWithSam();
    const ctx = { lab, world, capabilities: ['local-sam'] };
    const task = (id: string) => WINDOWS_USERS_GROUPS_LAB.tasks.find(candidate => candidate.id === id)!;

    expect((await evaluateCheckRule(task('create-alice').check, ctx)).passed).toBe(true);
    expect((await evaluateCheckRule(task('create-research-group').check, ctx)).passed).toBe(true);
    // alice is enabled, so the disable checkpoint must not pass yet.
    expect((await evaluateCheckRule(task('disable-alice').check, ctx)).passed).toBe(false);
    // bob does not exist yet.
    expect((await evaluateCheckRule(task('exercise-create-bob').check, ctx)).passed).toBe(false);

    // Observation tasks pass only with the concrete submitted values.
    for (const id of ['current-identity', 'account-properties', 'local-groups',
      'group-members', 'token-groups']) {
      expect((await evaluateCheckRule(task(id).check, ctx)).passed, id).toBe(true);
    }

    lab.runtimeState.machines['ws-01'].localSam!.users.alice.enabled = false;
    expect((await evaluateCheckRule(task('disable-alice').check, ctx)).passed).toBe(true);
    expect((await evaluateCheckRule(task('enable-alice').check, ctx)).passed).toBe(false);

    // Re-enable without a recorded disable must fail (the audit
    // bypass): final enabled state alone is not evidence.
    lab.runtimeState.machines['ws-01'].localSam!.users.alice.enabled = true;
    expect((await evaluateCheckRule(task('enable-alice').check, ctx)).passed).toBe(false);
    machine.setVolatile('lab.sam', { audit: [{
      action: 'sam-user.update', detail: 'alice', ok: true,
      targetSid: 'S-1-5-21-1-2-3-1000', targetEnabled: false
    }] });
    expect((await evaluateCheckRule(task('enable-alice').check, ctx)).passed).toBe(true);
  });

  it('rejects alice created without the prescribed full name/description', async () => {
    const { lab, world } = labWithSam();
    const alice = lab.runtimeState.machines['ws-01'].localSam!.users.alice;
    alice.fullName = ''; alice.description = '';
    const task = WINDOWS_USERS_GROUPS_LAB.tasks.find(candidate => candidate.id === 'create-alice')!;
    expect((await evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] })).passed)
      .toBe(false);
  });

  it('fails when the machine has no SAM state', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    delete lab.runtimeState.machines['ws-01'].localSam;
    const task = WINDOWS_USERS_GROUPS_LAB.tasks.find(candidate => candidate.id === 'create-alice')!;
    const result = await evaluateCheckRule(task.check, { lab, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
    expect(result.items[0].detail).toContain('no local SAM');
  });
});
