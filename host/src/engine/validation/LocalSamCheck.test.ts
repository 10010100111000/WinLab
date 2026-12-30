import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_USERS_GROUPS_LAB } from '../../labs/presets/windows-users-groups';
import { evaluateCheckRule } from './LabEvaluator';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

function labWithSam() {
  const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
  const machineSid = 'S-1-5-21-1-2-3';
  lab.runtimeState.machines['server-01'].localSam = {
    machineSid,
    nextRid: 1002,
    users: {
      administrator: {
        id: 'sam-user-server-01-500', name: 'Administrator', sid: `${machineSid}-500`,
        enabled: true, passwordNeverExpires: true
      },
      alice: {
        id: 'sam-user-server-01-1000', name: 'alice', sid: `${machineSid}-1000`,
        enabled: true, passwordNeverExpires: true
      }
    },
    groups: {
      research: {
        id: 'sam-group-server-01-1001', name: 'Research', sid: `${machineSid}-1001`,
        builtIn: false, members: [`${machineSid}-1000`]
      }
    }
  };
  return lab;
}

describe('local SAM check (Lab 01)', () => {
  it('passes only when the real SAM state matches user, enabled state and group', async () => {
    const lab = labWithSam();
    const ctx = { lab, capabilities: ['local-sam'] };
    const task = (id: string) => WINDOWS_USERS_GROUPS_LAB.tasks.find(candidate => candidate.id === id)!;

    expect((await evaluateCheckRule(task('create-alice').check, ctx)).passed).toBe(true);
    expect((await evaluateCheckRule(task('create-research-group').check, ctx)).passed).toBe(true);
    // alice is enabled, so the disable checkpoint must not pass yet.
    expect((await evaluateCheckRule(task('disable-alice').check, ctx)).passed).toBe(false);
    // bob does not exist yet.
    expect((await evaluateCheckRule(task('exercise-create-bob').check, ctx)).passed).toBe(false);

    lab.runtimeState.machines['server-01'].localSam!.users.alice.enabled = false;
    expect((await evaluateCheckRule(task('disable-alice').check, ctx)).passed).toBe(true);
    expect((await evaluateCheckRule(task('enable-alice').check, ctx)).passed).toBe(false);
  });

  it('fails when the machine has no SAM state', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    delete lab.runtimeState.machines['server-01'].localSam;
    const task = WINDOWS_USERS_GROUPS_LAB.tasks.find(candidate => candidate.id === 'create-alice')!;
    const result = await evaluateCheckRule(task.check, { lab, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
    expect(result.items[0].detail).toContain('no local SAM');
  });
});
