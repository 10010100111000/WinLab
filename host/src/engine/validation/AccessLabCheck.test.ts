import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_ACCESS_LAB } from '../../labs/presets/windows-access';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const ALICE = `${MACHINE_SID}-1003`;
const BOB = `${MACHINE_SID}-1004`;
const CHARLIE = `${MACHINE_SID}-1005`;
const READERS = `${MACHINE_SID}-1006`;
const EDITORS = `${MACHINE_SID}-1007`;
const ADMINS = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const USERS = 'S-1-5-32-545';

type Ace = { sid: string; type: string; rights: string; oi: boolean; ci: boolean; inherited: boolean };
const ace = (sid: string, rights: string, oi = true, ci = true, inherited = false, type = 'allow'): Ace =>
  ({ sid, type, rights, oi, ci, inherited });

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_ACCESS_LAB);
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid: MACHINE_SID,
    nextRid: 1008,
    users: {
      labadmin: { id: 'u-1002', name: 'labadmin', sid: `${MACHINE_SID}-1002`, enabled: true, passwordNeverExpires: true },
      alice: { id: 'u-1003', name: 'alice', sid: ALICE, enabled: true, passwordNeverExpires: true },
      bob: { id: 'u-1004', name: 'bob', sid: BOB, enabled: true, passwordNeverExpires: true },
      charlie: { id: 'u-1005', name: 'charlie', sid: CHARLIE, enabled: true, passwordNeverExpires: true }
    },
    groups: {
      researchreaders: { id: 'g-1006', name: 'ResearchReaders', sid: READERS, description: '', builtIn: false, members: [BOB] },
      researcheditors: { id: 'g-1007', name: 'ResearchEditors', sid: EDITORS, description: '', builtIn: false, members: [ALICE] }
    }
  };
  const world = new LabWorld({ id: 'access-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const note = {
    type: 'file', name: 'note.txt', content: 'Research draft\r\n',
    security: { owner: ADMINS, protected: false, aces: [
      ace(ADMINS, 'F', false, false, true), ace(SYSTEM, 'F', false, false, true),
      ace(USERS, 'RX', false, false, true)] }
  };
  const research: Record<string, unknown> = {
    type: 'dir', name: 'Research', children: { 'note.txt': note },
    security: { owner: ADMINS, protected: true, aces: [ace(ADMINS, 'F'), ace(SYSTEM, 'F'), ace(USERS, 'RX')] }
  };
  const reviewFile = (name: string, content: string, bobRights: string) => ({
    type: 'file', name, content,
    security: { owner: ADMINS, protected: true, aces: [
      ace(ADMINS, 'F', false, false), ace(SYSTEM, 'F', false, false),
      ace(BOB, bobRights, false, false)] }
  });
  const review = {
    type: 'dir', name: 'Review',
    children: {
      'public.txt': reviewFile('public.txt', 'public review content\r\n', 'R'),
      'draft.txt': reviewFile('draft.txt', 'draft review content\r\n', 'M'),
      archive: {
        type: 'dir', name: 'archive',
        children: { 'old.txt': {
          type: 'file', name: 'old.txt', content: 'archived review content\r\n',
          security: { owner: ADMINS, protected: false, aces: [
            ace(ADMINS, 'F', false, false, true), ace(SYSTEM, 'F', false, false, true)] }
        } },
        security: { owner: ADMINS, protected: true, aces: [ace(ADMINS, 'F'), ace(SYSTEM, 'F')] }
      }
    },
    security: { owner: ADMINS, protected: true, aces: [
      ace(ADMINS, 'F'), ace(SYSTEM, 'F'), ace(BOB, 'RX', false, false)] }
  };
  const publish = () => machine.setExtensionState('os.fs', {
    drives: { C: { type: 'dir', name: '', children: {
      winlab: { type: 'dir', name: 'WinLab', children: { research, review } }
    } } }
  });
  publish();
  const task = (id: string) => WINDOWS_ACCESS_LAB.tasks.find(candidate => candidate.id === id)!;
  const run = (id: string) => evaluateCheckRule(task(id).check, { lab, world, capabilities: ['filesystem'] });
  return { lab, research, note, review, publish, run };
}

describe('access lab check (Lab 04)', () => {
  it('department permissions fail on the seeded DACL and pass after grant + Users removal', async () => {
    const { research, note, publish, run } = setup();
    expect((await run('department-permissions')).passed).toBe(false);

    (research.security as { aces: Ace[] }).aces = [
      ace(ADMINS, 'F'), ace(SYSTEM, 'F'), ace(READERS, 'RX'), ace(EDITORS, 'M')];
    note.security.aces = [
      ace(ADMINS, 'F', false, false, true), ace(SYSTEM, 'F', false, false, true),
      ace(READERS, 'RX', false, false, true), ace(EDITORS, 'M', false, false, true)];
    publish();
    expect((await run('department-permissions')).passed).toBe(true);
    expect((await run('read-modify-full-control')).passed).toBe(true);
    expect((await run('owner-and-permission-management')).passed).toBe(true);
  });

  it('inheritance, deny and review checks follow the lesson state chain', async () => {
    const { lab, research, note, review, publish, run } = setup();
    const sam = lab.runtimeState.machines['ws-01'].localSam!;
    (research.security as { aces: Ace[] }).aces = [
      ace(ADMINS, 'F'), ace(SYSTEM, 'F'), ace(READERS, 'RX'), ace(EDITORS, 'M'), ace(CHARLIE, 'RX')];
    note.security.aces = [
      ace(ADMINS, 'F', false, false, true), ace(SYSTEM, 'F', false, false, true),
      ace(READERS, 'RX', false, false, true), ace(EDITORS, 'M', false, false, true),
      ace(CHARLIE, 'RX', false, false, true)];
    (research.children as Record<string, unknown>).archive = {
      type: 'dir', name: 'Archive',
      children: { 'old.txt': {
        type: 'file', name: 'old.txt', content: 'old research\r\n',
        security: { owner: ADMINS, protected: false, aces: [
          ace(READERS, 'RX', false, false, true), ace(EDITORS, 'M', false, false, true)] }
      } },
      security: { owner: ADMINS, protected: true, aces: [
        ace(ADMINS, 'F'), ace(SYSTEM, 'F'), ace(READERS, 'RX'), ace(EDITORS, 'M')] }
    };
    publish();
    expect((await run('permission-inheritance')).passed).toBe(true);

    // Task 6 intermediate state: bob in editors + explicit Deny Write.
    sam.groups.researcheditors.members.push(BOB);
    note.security.aces.push(ace(BOB, 'W', false, false, false, 'deny'));
    publish();
    expect((await run('allow-and-deny')).passed).toBe(true);
    // Review check must fail until cleanup + draft append happen.
    expect((await run('review-investigation')).passed).toBe(false);

    sam.groups.researcheditors.members = [ALICE];
    note.security.aces = note.security.aces.filter(a => a.type !== 'deny');
    (research.security as { aces: Ace[] }).aces =
      (research.security as { aces: Ace[] }).aces.filter(a => a.sid !== CHARLIE);
    (review.children['draft.txt'] as { content: string }).content += 'review-test\r\n';
    publish();
    expect((await run('review-investigation')).passed).toBe(true);
  });
});
