import { z } from 'zod';
import { LocalSamError, type LocalSamProjection } from '../../machine/MachineSamEngine';
import type { RuntimeEngineRequest, RuntimeHandlerContext } from './RuntimeHandlerContext';

const userProperties = z.object({
  fullName: z.string().max(128).optional(),
  description: z.string().max(256).optional(),
  enabled: z.boolean().optional(),
  passwordNeverExpires: z.boolean().optional(),
  mustChange: z.boolean().optional(),
  cannotChange: z.boolean().optional(),
  profilePath: z.string().optional(),
  logonScript: z.string().optional(),
  homeDirectory: z.string().optional()
});
const newUser = userProperties.extend({ name: z.string(), password: z.string().optional() });
const account = z.object({ username: z.string() });
const groupAccount = z.object({ group: z.string() });
const groupMember = groupAccount.extend({
  member: z.string(),
  displayName: z.string().max(256).optional()
});

export async function handleMachineSamRequest(
  ctx: RuntimeHandlerContext,
  request: RuntimeEngineRequest
): Promise<boolean> {
  if (!request.operation.startsWith('machine.sam.')) return false;
  const { labId, machineId } = ctx.identity;
  const sam = ctx.machineSamEngine;
  const args = request.arguments;
  const operations: Record<string, () => Promise<LocalSamProjection>> = {
    'machine.sam.list': () => sam.getProjection(labId, machineId),
    'machine.sam.user.create': () => sam.createUser(labId, machineId, newUser.parse(args)),
    'machine.sam.user.update': () => {
      const { username, unlock } = account.extend({ unlock: z.boolean().optional() }).parse(args);
      return sam.updateUser(labId, machineId, username, userProperties.parse(args), unlock);
    },
    'machine.sam.user.change-password': () => {
      const { username, current, password } = account.extend({ current: z.string(), password: z.string() }).parse(args);
      return sam.changePassword(labId, machineId, username, current, password);
    },
    'machine.sam.user.set-password': () => {
      const { username, password } = account.extend({ password: z.string() }).parse(args);
      return sam.setUserPassword(labId, machineId, username, password);
    },
    'machine.sam.user.set-enabled': () => {
      const { username, enabled } = account.extend({ enabled: z.boolean() }).parse(args);
      return sam.setUserEnabled(labId, machineId, username, enabled);
    },
    'machine.sam.user.rename': () => {
      const { username, name } = account.extend({ name: z.string() }).parse(args);
      return sam.renameUser(labId, machineId, username, name);
    },
    'machine.sam.user.delete': () => sam.deleteUser(labId, machineId, account.parse(args).username),
    'machine.sam.group.create': () => {
      const { name, description, members } = z.object({
        name: z.string(), description: z.string().max(256).default(''), members: z.array(z.string()).default([])
      }).parse(args);
      return sam.createGroup(labId, machineId, name, description, members);
    },
    'machine.sam.group.update': () => {
      const { group, description } = groupAccount.extend({ description: z.string().max(256) }).parse(args);
      return sam.updateGroup(labId, machineId, group, description);
    },
    'machine.sam.group.rename': () => {
      const { group, name } = groupAccount.extend({ name: z.string() }).parse(args);
      return sam.renameGroup(labId, machineId, group, name);
    },
    'machine.sam.group.delete': () => sam.deleteGroup(labId, machineId, groupAccount.parse(args).group),
    'machine.sam.group.add-member': () => {
      const { group, member, displayName } = groupMember.parse(args);
      return sam.addGroupMember(labId, machineId, group, member, displayName);
    },
    'machine.sam.group.remove-member': () => {
      const { group, member } = groupMember.parse(args);
      return sam.removeGroupMember(labId, machineId, group, member);
    }
  };
  if (!Object.hasOwn(operations, request.operation)) return false;
  try {
    ctx.sendResponse({ ok: true, result: await operations[request.operation]() });
  } catch (error) {
    ctx.sendResponse({ ok: false, error: {
      code: error instanceof LocalSamError ? error.code : error instanceof z.ZodError ? 'InvalidArgument' : 'MachineEngineError',
      message: error instanceof z.ZodError ? 'Invalid local account arguments.' : error instanceof Error ? error.message : String(error),
      retryable: false
    } });
  }
  return true;
}
