import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const LOCAL_SAM_CHECK = 'machine.localSam';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  user: z.string().min(1),
  enabled: z.boolean().optional(),
  group: z.string().min(1).optional()
});

const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * Reads the machine's real local SAM state (runtimeState.machines[].localSam):
 * the user must exist, optionally with the required enabled state, and
 * optionally as a direct member (by SID) of the named local group.
 */
export const checkLocalSam: CustomCheckHandler = async (input, { lab }) => {
  const { machineId, user: userName, enabled, group: groupName } = parametersSchema.parse(input);
  const result = (label: string, passed: boolean, detail?: string) =>
    ({ passed, items: [{ label, passed, detail: passed ? undefined : detail }] });

  const sam = lab.runtimeState.machines[machineId]?.localSam;
  if (!sam) return result('Local SAM available', false, `Machine "${machineId}" has no local SAM state.`);

  const user = Object.values(sam.users).find(candidate => sameName(candidate.name, userName));
  if (!user) return result(`Local user ${userName} exists`, false, `Create the local user "${userName}" on ${machineId}.`);
  if (enabled !== undefined && user.enabled !== enabled) {
    return result(
      `Local user ${userName} is ${enabled ? 'enabled' : 'disabled'}`,
      false,
      `"${userName}" is currently ${user.enabled ? 'enabled' : 'disabled'}.`
    );
  }
  if (groupName) {
    const group = Object.values(sam.groups).find(candidate => sameName(candidate.name, groupName));
    if (!group) return result(`Local group ${groupName} exists`, false, `Create the local group "${groupName}" on ${machineId}.`);
    if (!group.members.some(sid => sameName(sid, user.sid))) {
      return result(`${userName} is a member of ${groupName}`, false, `Add "${userName}" to the local group "${groupName}".`);
    }
    return result(`${userName} exists${enabled === undefined ? '' : enabled ? ' and is enabled' : ' and is disabled'} in ${groupName}`, true);
  }
  return result(`Local user ${userName} exists${enabled === undefined ? '' : enabled ? ' and is enabled' : ' and is disabled'}`, true);
};
