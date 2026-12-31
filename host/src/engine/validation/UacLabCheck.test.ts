import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_UAC_LAB } from '../../labs/presets/windows-uac';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const LABADMIN = `${MACHINE_SID}-1002`;
const BOB = `${MACHINE_SID}-1004`;
const ADMINS = 'S-1-5-32-544';
const PROTECTED = 'C:\\WinLab\\Protected';
const INTEGRITY = 'C:\\WinLab\\integrity.txt';

const shell = (pid: number, ppid: number, sid: string, level: string,
  elevated: boolean, image = 'cmd.exe') => ({
  pid, ppid, image, fixture: false,
  token: {
    principalSid: sid, integrityLevel: level, isElevated: elevated,
    denyOnlySids: sid === LABADMIN && !elevated ? [ADMINS] : []
  }
});

const filteredShell = shell(2000, 1000, LABADMIN, 'Medium', false);
const elevatedShell = shell(2004, 1000, LABADMIN, 'High', true);
const bobShell = shell(2008, 1000, BOB, 'Medium', false);

interface State {
  processes: unknown[];
  elevationAudit: Array<Record<string, unknown>>;
  ops: Array<Record<string, unknown>>;
  answers: string | null;
  investigation: string | null;
  elevatedFile: boolean;
  normalFile: boolean;
  integrityFile: boolean;
  integrityLabel: string | null;
  integrityAces: unknown[];
}

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_UAC_LAB);
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid: MACHINE_SID, nextRid: 1005,
    users: {
      labadmin: { id: 'u-1002', name: 'labadmin', sid: LABADMIN, enabled: true, passwordNeverExpires: true },
      bob: { id: 'u-1004', name: 'bob', sid: BOB, enabled: true, passwordNeverExpires: true }
    },
    groups: {}
  } as never;
  const world = new LabWorld({ id: 'uac-lab-check' });
  const machine = world.createMachine({
    id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01'
  });
  const state: State = {
    processes: [filteredShell],
    elevationAudit: [],
    ops: [],
    answers: null,
    investigation: null,
    elevatedFile: false,
    normalFile: false,
    integrityFile: false,
    integrityLabel: null,
    integrityAces: []
  };
  const publish = () => {
    machine.setVolatile('lab.processes', { processes: state.processes });
    machine.setVolatile('lab.uac', {
      elevationAudit: state.elevationAudit,
      protectedDir: true,
      elevatedFile: state.elevatedFile,
      normalFile: state.normalFile,
      integrityFile: state.integrityFile,
      integrityLabel: state.integrityLabel,
      integrityAces: state.integrityAces
    });
    machine.setVolatile('lab.fileOps', { audit: state.ops });
    const children: Record<string, unknown> = {};
    if (state.answers != null) {
      children['lab06-answers.txt'] = { type: 'file', name: 'lab06-answers.txt', content: state.answers };
    }
    if (state.investigation != null) {
      children['lab06-investigation.txt'] =
        { type: 'file', name: 'lab06-investigation.txt', content: state.investigation };
    }
    machine.setExtensionState('os.fs', {
      drives: { C: { type: 'dir', name: '', children: {
        users: { type: 'dir', name: 'Users', children: {
          labadmin: { type: 'dir', name: 'labadmin', children }
        } }
      } } }
    });
  };
  publish();
  const run = (id: string) => {
    const task = WINDOWS_UAC_LAB.tasks.find(candidate => candidate.id === id)!;
    return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
  };
  return { state, publish, run };
}

const op = (action: string, detail: string, ok: boolean,
  principalName: string, integrityLevel: string, isElevated: boolean,
  extra: Record<string, unknown> = {}) =>
  ({ action, detail, ok, principalName, integrityLevel, isElevated, ...extra });

describe('UAC lab check (Lab 06)', () => {
  it('Task 1/2 need the actual denied and elevated writes', async () => {
    const { state, publish, run } = setup();
    expect((await run('admin-access-denied')).passed).toBe(false);
    state.ops = [
      op('list', PROTECTED, true, 'labadmin', 'Medium', false),
      op('write', `${PROTECTED}\\normal.txt`, false, 'labadmin', 'Medium', false)
    ];
    publish();
    expect((await run('admin-access-denied')).passed).toBe(true);

    // Elevated shell + file alone do not prove who wrote elevated.txt.
    state.processes = [filteredShell, elevatedShell];
    state.elevatedFile = true;
    publish();
    expect((await run('compare-two-prompts')).passed).toBe(false);
    state.ops.push(op('write', `${PROTECTED}\\elevated.txt`, true,
      'labadmin', 'High', true, { at: '2026-12-31T01:00:00.000Z' }));
    publish();
    expect((await run('compare-two-prompts')).passed).toBe(true);
  });

  it('Task 3 dual token needs child processes inheriting each level', async () => {
    const { state, publish, run } = setup();
    state.processes = [filteredShell, elevatedShell];
    publish();
    expect((await run('admin-approval-mode')).passed).toBe(false);
    state.processes = [
      filteredShell, elevatedShell,
      shell(2012, 2000, LABADMIN, 'Medium', false, 'powershell.exe'),
      shell(2016, 2004, LABADMIN, 'High', true, 'powershell.exe')
    ];
    publish();
    expect((await run('admin-approval-mode')).passed).toBe(true);
  });

  it('Task 4 integrity label needs Medium denial and High append', async () => {
    const { state, publish, run } = setup();
    state.processes = [filteredShell, elevatedShell];
    state.integrityFile = true;
    state.integrityLabel = 'High';
    state.integrityAces = [{ sid: 'S-1-5-32-545', type: 'allow', rights: 'M' }];
    publish();
    expect((await run('integrity-level')).passed).toBe(false);
    state.ops = [
      op('read', INTEGRITY, true, 'labadmin', 'Medium', false),
      op('append', INTEGRITY, false, 'labadmin', 'Medium', false)
    ];
    publish();
    expect((await run('integrity-level')).passed).toBe(false);
    state.ops.push(op('append', INTEGRITY, true, 'labadmin', 'High', true));
    publish();
    expect((await run('integrity-level')).passed).toBe(true);
  });

  it('Task 5 credentials do not satisfy Task 6 consent', async () => {
    const { state, publish, run } = setup();
    state.processes = [filteredShell, elevatedShell, bobShell];
    state.elevationAudit = [
      { user: 'labadmin', prompt: 'consent', result: 'approved-consent', at: 1000 },
      { user: 'bob', prompt: 'credentials', result: 'cancelled', at: 2000 },
      { user: 'bob', prompt: 'credentials', result: 'approved-credentials', at: 3000 }
    ];
    publish();
    expect((await run('consent-vs-credentials')).passed).toBe(true);
    // Task 2 consent + Task 5 credentials must not pre-pass Task 6.
    expect((await run('request-elevation')).passed).toBe(false);
    state.elevationAudit.push(
      { user: 'labadmin', prompt: 'consent', result: 'cancelled', at: 4000 },
      { user: 'labadmin', prompt: 'consent', result: 'approved-consent', at: 5000 });
    publish();
    expect((await run('request-elevation')).passed).toBe(true);
  });

  it('Task 7 policy defaults alone do not pass without recorded values', async () => {
    const { state, publish, run } = setup();
    expect((await run('uac-policy')).passed).toBe(false);
    state.answers = 'T7 EnableLUA=1 ConsentPromptBehaviorAdmin=5 '
      + 'ConsentPromptBehaviorUser=3 PromptOnSecureDesktop=1 FilterAdministratorToken=0\r\n';
    publish();
    expect((await run('uac-policy')).passed).toBe(true);
  });

  it('Task 8 needs three windows and the evidence table', async () => {
    const { state, publish, run } = setup();
    state.processes = [filteredShell, elevatedShell];
    state.elevationAudit = [
      { user: 'labadmin', prompt: 'consent', result: 'approved-consent', at: 1000 },
      { user: 'bob', prompt: 'credentials', result: 'approved-credentials', at: 2000 }
    ];
    state.elevatedFile = true;
    state.integrityFile = true;
    state.integrityLabel = 'High';
    publish();
    expect((await run('review-investigation')).passed).toBe(false);
    state.processes = [filteredShell, elevatedShell, bobShell];
    publish();
    expect((await run('review-investigation')).passed).toBe(false);
    state.investigation = [
      `labadmin ordinary ${LABADMIN} Medium Administrators deny only (filtered token)`,
      `labadmin elevated ${LABADMIN} High Administrators enabled`,
      `bob ordinary ${BOB} Medium`,
      'Group membership is not process permission: the filtered token marks '
        + 'Administrators deny-only; High integrity still must pass the object DACL.'
    ].join('\r\n');
    publish();
    expect((await run('review-investigation')).passed).toBe(true);
  });
});
