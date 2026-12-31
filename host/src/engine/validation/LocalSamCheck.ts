import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState, samAudit, sameText
} from './labAudit';

export const LOCAL_SAM_CHECK = 'machine.localSam';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'enumerate', 'guest-state', 'groups', 'members',
    'token-groups', 'account'
  ]).optional(),
  user: z.string().min(1).optional(),
  enabled: z.boolean().optional(),
  group: z.string().min(1).optional(),
  fullName: z.string().optional(),
  description: z.string().optional(),
  mustChange: z.boolean().optional(),
  /** Re-enable tasks: current enabled state alone also matches
   *  "never disabled", so require a recorded disable of this exact
   *  account (same SID) in the SAM operation audit. */
  requireDisableHistory: z.boolean().optional()
});

const ANSWERS = 'C:\\Users\\labadmin\\lab01-answers.txt';

/**
 * Lab 01 (users and groups) checkpoints. State tasks read the real
 * local SAM; re-enable tasks additionally require the recorded
 * disable in the SAM operation audit (lab.sam), because the final
 * enabled snapshot is identical whether or not the account was ever
 * disabled. Observation tasks have a submission file
 * (lab01-answers.txt): each task's line must carry the concrete
 * values the learner observed, compared against the live SAM /
 * hostname, so "record X" is checked rather than assumed.
 */
export const checkLocalSam: CustomCheckHandler = async (input, { lab, world }) => {
  const params = parametersSchema.parse(input);
  const { machineId } = params;
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const sam = lab.runtimeState.machines[machineId]?.localSam;
  if (!sam) {
    item('Local SAM available', false, `Machine "${machineId}" has no local SAM state.`);
    return done();
  }
  const user = (name: string) => Object.values(sam.users).find(u => sameText(u.name, name));
  const group = (name: string) => Object.values(sam.groups).find(g => sameText(g.name, name));
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const answerItem = (prefix: string, label: string, needles: string[], hint: string) => {
    const line = answerLine(answers, prefix);
    item(label, containsAll(line, needles),
      line == null
        ? `Write the ${prefix} result line into ${ANSWERS} (${hint}).`
        : `The ${prefix} line in ${ANSWERS} must record: ${hint}.`);
  };

  switch (params.mode) {
    case 'identity': {
      const host = world?.getMachine(machineId)?.identity.computerName ?? 'WS01';
      answerItem('T1', `Answers record hostname ${host} and identity ${host}\\labadmin`,
        [host, 'labadmin'], `hostname and whoami output, e.g. "T1 ${host} ${host}\\labadmin"`);
      return done();
    }
    case 'enumerate': {
      const names = ['Administrator', 'Guest', 'labadmin'].filter(name => user(name));
      answerItem('T2', 'Answers list the enumerated local users',
        names, `the net user list, e.g. "T2 ${names.join(' ')}"`);
      return done();
    }
    case 'guest-state': {
      const guest = user('Guest');
      item('Guest account exists and is disabled', !!guest && !guest.enabled,
        'Guest should stay disabled; do not enable the built-in Guest account.');
      const line = answerLine(answers, 'T3');
      item('Answers state Guest is disabled and name the Account active field',
        containsAll(line, ['guest', 'account active'])
          && /(false|no\b|disabled|禁用|未启用)/i.test(line ?? ''),
        `Write e.g. "T3 Guest disabled, Account active: No" into ${ANSWERS}.`);
      return done();
    }
    case 'groups': {
      answerItem('T4', 'Answers list Administrators and Users among the local groups',
        ['administrators', 'users'], 'the net localgroup list, e.g. "T4 Administrators Users ..."');
      return done();
    }
    case 'members': {
      const admins = group('Administrators');
      const memberNames = (admins?.members ?? [])
        .map(sid => Object.values(sam.users).find(u => sameText(u.sid, sid))?.name)
        .filter((name): name is string => !!name);
      item('Administrators group exists with members', memberNames.length > 0);
      answerItem('T5', 'Answers record every Administrators member',
        memberNames, `net localgroup Administrators members, e.g. "T5 ${memberNames.join(' ')}"`);
      return done();
    }
    case 'token-groups': {
      const line = answerLine(answers, 'T10');
      item('Answers record Administrators S-1-5-32-544 as deny-only in the filtered token',
        containsAll(line, ['s-1-5-32-544'])
          && /(deny only|deny-only|仅拒绝|仅用于拒绝)/i.test(line ?? ''),
        'In the ordinary (non-elevated) window run whoami /groups and write e.g. '
        + `"T10 S-1-5-32-544 deny only" into ${ANSWERS}.`);
      return done();
    }
    default: {
      const userName = params.user ?? '';
      const account = user(userName);
      item(`Local user ${userName} exists`, !!account,
        `Create the local user "${userName}" on ${machineId}.`);
      if (!account) return done();
      if (params.enabled !== undefined) {
        item(`Local user ${userName} is ${params.enabled ? 'enabled' : 'disabled'}`,
          account.enabled === params.enabled,
          `"${userName}" is currently ${account.enabled ? 'enabled' : 'disabled'}.`);
      }
      if (params.fullName !== undefined) {
        item(`${userName} full name is "${params.fullName}"`,
          sameText(account.fullName, params.fullName),
          `Set the full name (lusrmgr properties or net user ${userName} /fullname:"${params.fullName}").`);
      }
      if (params.description !== undefined) {
        item(`${userName} description is "${params.description}"`,
          sameText(account.description, params.description),
          `Set the description (net user ${userName} /comment:"${params.description}").`);
      }
      if (params.mustChange !== undefined) {
        item(`${userName} must-change-password is ${params.mustChange ? 'set' : 'not set'}`,
          !!account.mustChange === params.mustChange,
          params.mustChange
            ? 'Tick "User must change password at next logon".'
            : 'Leave "User must change password at next logon" unticked.');
      }
      if (params.group) {
        const grp = group(params.group);
        item(`Local group ${params.group} exists`, !!grp,
          `Create the local group "${params.group}" on ${machineId}.`);
        if (grp) {
          item(`${userName} is a member of ${params.group}`,
            grp.members.some(sid => sameText(sid, account.sid)),
            `Add "${userName}" to the local group "${params.group}".`);
        }
      }
      if (params.requireDisableHistory) {
        const audit = samAudit(world, machineId);
        const disabledAt = audit.findIndex(entry => entry.ok
          && entry.action === 'sam-user.update'
          && sameText(entry.detail, userName)
          && sameText(entry.targetSid, account.sid)
          && entry.targetEnabled === false);
        item(`${userName} was actually disabled before being re-enabled`,
          disabledAt >= 0 && account.enabled,
          `Disable ${userName} first (net user ${userName} /active:no), check that task, `
          + 'then re-enable; the final enabled state alone does not prove the disable happened.');
      }
      return done();
    }
  }
};
