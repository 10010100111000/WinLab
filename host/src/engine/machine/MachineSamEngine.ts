import type { LabRecord, LocalSamGroupRecord, LocalSamState, LocalSamUserRecord, MachineId } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { SecretVault } from '../../storage/SecretVault';
import type { LsassLogonSession, LsassSessionEngine } from '../security/LsassSessionEngine';

export interface LocalSamUserView {
  id: string;
  name: string;
  fullName?: string;
  description?: string;
  sid: string;
  enabled: boolean;
  passwordNeverExpires: boolean;
  hasPassword: boolean;
}

export interface LocalSamProjection {
  machineId: string;
  machineSid: string;
  users: LocalSamUserView[];
  groups: LocalSamGroupRecord[];
}

export interface CreateLocalUserInput {
  name: string;
  password?: string;
  fullName?: string;
  description?: string;
  enabled?: boolean;
  passwordNeverExpires?: boolean;
}

export type LocalLogonResult =
  | {
      ok: true;
      session: LsassLogonSession;
      principal: {
        name: string;
        sid: string;
        domain: string;
        tokenSids: string[];
        isAdmin: boolean;
      };
    }
  | {
      ok: false;
      code:
        | 'LOCAL_SAM_UNAVAILABLE_ON_DC'
        | 'INVALID_CREDENTIALS'
        | 'ACCOUNT_DISABLED'
        | 'MACHINE_NOT_FOUND';
      message: string;
    };

const VALID_USERNAME_RE = /^[^\\/:*?"<>|+=;,[\]]{1,64}$/;

function deterministicMachineSid(machineId: string): string {
  let h1 = 2166136261;
  let h2 = 16777619;
  let h3 = 3735928559;
  for (let i = 0; i < machineId.length; i += 1) {
    const c = machineId.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 2246822519) >>> 0;
    h3 = Math.imul(h3 ^ (c * 31), 3266489917) >>> 0;
  }
  return `S-1-5-21-${(h1 % 3_000_000_000) + 100_000}-${(h2 % 3_000_000_000) + 100_000}-${(h3 % 3_000_000_000) + 100_000}`;
}

function buildDefaultSam(machineId: string): LocalSamState {
  const machineSid = deterministicMachineSid(machineId);
  const adminSid = `${machineSid}-500`;
  const guestSid = `${machineSid}-501`;
  return {
    machineSid,
    nextRid: 1000,
    users: {
      administrator: {
        id: `sam-user-${machineId}-500`,
        name: 'Administrator',
        fullName: 'Administrator',
        description: 'Built-in account for administering the computer/domain',
        sid: adminSid,
        enabled: true,
        passwordNeverExpires: true
      },
      guest: {
        id: `sam-user-${machineId}-501`,
        name: 'Guest',
        fullName: 'Guest',
        description: 'Built-in account for guest access to the computer/domain',
        sid: guestSid,
        enabled: false,
        passwordNeverExpires: true
      }
    },
    groups: {
      administrators: {
        id: `sam-group-${machineId}-544`,
        name: 'Administrators',
        description: 'Administrators have complete and unrestricted access to the computer/domain',
        sid: 'S-1-5-32-544',
        builtIn: true,
        members: [adminSid]
      },
      users: {
        id: `sam-group-${machineId}-545`,
        name: 'Users',
        description: 'Users are prevented from making accidental or intentional system-wide changes',
        sid: 'S-1-5-32-545',
        builtIn: true,
        members: []
      },
      'remote-desktop-users': {
        id: `sam-group-${machineId}-555`,
        name: 'Remote Desktop Users',
        description: 'Members in this group are granted the right to logon remotely',
        sid: 'S-1-5-32-555',
        builtIn: true,
        members: []
      },
      'backup-operators': {
        id: `sam-group-${machineId}-551`,
        name: 'Backup Operators',
        description: 'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files',
        sid: 'S-1-5-32-551',
        builtIn: true,
        members: []
      }
    }
  };
}

function projectUser(user: LocalSamUserRecord): LocalSamUserView {
  return {
    id: user.id,
    name: user.name,
    ...(user.fullName ? { fullName: user.fullName } : {}),
    ...(user.description ? { description: user.description } : {}),
    sid: user.sid,
    enabled: user.enabled,
    passwordNeverExpires: user.passwordNeverExpires,
    hasPassword: Boolean(user.credentialRef)
  };
}

function projectSam(machineId: string, sam: LocalSamState): LocalSamProjection {
  return {
    machineId,
    machineSid: sam.machineSid,
    users: Object.values(sam.users).map(projectUser).sort((a, b) => a.name.localeCompare(b.name)),
    groups: Object.values(sam.groups)
      .map(g => ({ ...g, members: [...g.members] }))
      .sort((a, b) => a.name.localeCompare(b.name))
  };
}

function findUserEntry(sam: LocalSamState, usernameOrSid: string): [string, LocalSamUserRecord] | undefined {
  const needle = usernameOrSid.trim().toLowerCase();
  return Object.entries(sam.users).find(
    ([key, u]) => key.toLowerCase() === needle || u.name.toLowerCase() === needle || u.sid.toLowerCase() === needle
  );
}

function findGroupEntry(sam: LocalSamState, groupNameOrSid: string): [string, LocalSamGroupRecord] | undefined {
  const needle = groupNameOrSid.trim().toLowerCase();
  return Object.entries(sam.groups).find(
    ([key, g]) => key.toLowerCase() === needle || g.name.toLowerCase() === needle || g.sid.toLowerCase() === needle
  );
}

function isActiveDomainController(lab: LabRecord, machineId: MachineId): boolean {
  return Object.values(lab.runtimeState.domainControllers).some(
    dc => dc.machineId === machineId && dc.promotionState === 'active'
  );
}

/**
 * Authoritative Host Local SAM engine.
 * Stores local users, local groups, and PBKDF2 password verifiers (in SecretVault),
 * and authenticates local interactive logons into LsassSessionEngine.
 */
export class MachineSamEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault,
    private readonly lsassSessionEngine: LsassSessionEngine
  ) {}

  async ensureDefaultSam(labId: string, machineId: MachineId): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      if (!runtime.localSam) {
        runtime.localSam = buildDefaultSam(machineId);
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: projectSam(machineId, runtime.localSam), changed: true };
      }
      return { value: projectSam(machineId, runtime.localSam), changed: false };
    });
  }

  async getProjection(labId: string, machineId: MachineId): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    const runtime = lab.runtimeState.machines[machineId];
    if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
    const sam = runtime.localSam ?? buildDefaultSam(machineId);
    return projectSam(machineId, sam);
  }

  async createUser(
    labId: string,
    machineId: MachineId,
    input: CreateLocalUserInput
  ): Promise<LocalSamProjection> {
    const name = input.name.trim();
    if (!name || !VALID_USERNAME_RE.test(name)) {
      throw new Error(`Invalid local username: "${input.name}".`);
    }
    const key = name.toLowerCase();
    const credentialRef = input.password && input.password.length > 0
      ? await this.secretVault.create(labId, 'local-user-password', input.password, machineId)
      : undefined;

    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      if (findUserEntry(sam, name)) {
        throw new Error(`Local user "${name}" already exists.`);
      }
      const rid = sam.nextRid++;
      const sid = `${sam.machineSid}-${rid}`;
      sam.users[key] = {
        id: `sam-user-${machineId}-${rid}`,
        name,
        ...(input.fullName ? { fullName: input.fullName } : {}),
        ...(input.description ? { description: input.description } : {}),
        sid,
        enabled: input.enabled !== false,
        passwordNeverExpires: input.passwordNeverExpires !== false,
        ...(credentialRef ? { credentialRef } : {})
      };
      // New local users automatically join the built-in Users group (S-1-5-32-545)
      const usersGroup = sam.groups.users;
      if (usersGroup && !usersGroup.members.includes(sid)) {
        usersGroup.members.push(sid);
      }
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: projectSam(machineId, sam), changed: true };
    });
  }

  async setUserPassword(
    labId: string,
    machineId: MachineId,
    username: string,
    password: string
  ): Promise<LocalSamProjection> {
    const credentialRef = password.length > 0
      ? await this.secretVault.create(labId, 'local-user-password', password, machineId)
      : undefined;

    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      const entry = findUserEntry(sam, username);
      if (!entry) throw new Error(`Local user "${username}" was not found.`);
      const [, user] = entry;
      if (credentialRef) user.credentialRef = credentialRef;
      else delete user.credentialRef;
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: projectSam(machineId, sam), changed: true };
    });
  }

  async setUserEnabled(
    labId: string,
    machineId: MachineId,
    username: string,
    enabled: boolean
  ): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      const entry = findUserEntry(sam, username);
      if (!entry) throw new Error(`Local user "${username}" was not found.`);
      entry[1].enabled = Boolean(enabled);
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: projectSam(machineId, sam), changed: true };
    });
  }

  async deleteUser(
    labId: string,
    machineId: MachineId,
    username: string
  ): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      const entry = findUserEntry(sam, username);
      if (!entry) throw new Error(`Local user "${username}" was not found.`);
      const [key, user] = entry;
      if (user.sid.endsWith('-500') || user.sid.endsWith('-501')) {
        throw new Error(`Built-in account "${user.name}" cannot be deleted.`);
      }
      delete sam.users[key];
      for (const group of Object.values(sam.groups)) {
        group.members = group.members.filter(m => m.toLowerCase() !== user.sid.toLowerCase());
      }
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: projectSam(machineId, sam), changed: true };
    });
  }

  async addGroupMember(
    labId: string,
    machineId: MachineId,
    groupNameOrSid: string,
    memberSidOrUsername: string
  ): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      const groupEntry = findGroupEntry(sam, groupNameOrSid);
      if (!groupEntry) throw new Error(`Local group "${groupNameOrSid}" was not found.`);
      const [, group] = groupEntry;
      const localUser = findUserEntry(sam, memberSidOrUsername);
      const memberSid = localUser ? localUser[1].sid : memberSidOrUsername.trim();
      if (!memberSid) throw new Error('Member SID or username is required.');
      if (!group.members.some(m => m.toLowerCase() === memberSid.toLowerCase())) {
        group.members.push(memberSid);
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: projectSam(machineId, sam), changed: true };
      }
      return { value: projectSam(machineId, sam), changed: false };
    });
  }

  async removeGroupMember(
    labId: string,
    machineId: MachineId,
    groupNameOrSid: string,
    memberSidOrUsername: string
  ): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      const groupEntry = findGroupEntry(sam, groupNameOrSid);
      if (!groupEntry) throw new Error(`Local group "${groupNameOrSid}" was not found.`);
      const [, group] = groupEntry;
      const localUser = findUserEntry(sam, memberSidOrUsername);
      const targetSid = (localUser ? localUser[1].sid : memberSidOrUsername.trim()).toLowerCase();
      const next = group.members.filter(m => m.toLowerCase() !== targetSid);
      if (next.length !== group.members.length) {
        group.members = next;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: projectSam(machineId, sam), changed: true };
      }
      return { value: projectSam(machineId, sam), changed: false };
    });
  }

  /**
   * Authoritative local SAM interactive authentication.
   * Rejects on active Domain Controllers (which have no local SAM logon authority),
   * verifies PBKDF2 password verifier in SecretVault, computes local group token SIDs,
   * and registers an interactive session in LsassSessionEngine.
   */
  async authenticateLocal(
    labId: string,
    machineId: MachineId,
    username: string,
    password: string,
    resumeLogonId?: string
  ): Promise<LocalLogonResult> {
    const lab = await this.repository.getLab(labId);
    const def = lab.blueprint.machines[machineId];
    const runtime = lab.runtimeState.machines[machineId];
    if (!def || !runtime) {
      return { ok: false, code: 'MACHINE_NOT_FOUND', message: `Machine not found: ${machineId}` };
    }
    if (isActiveDomainController(lab, machineId)) {
      return {
        ok: false,
        code: 'LOCAL_SAM_UNAVAILABLE_ON_DC',
        message: 'Local SAM authentication is not available on an active Domain Controller.'
      };
    }

    const sam = runtime.localSam ?? buildDefaultSam(machineId);
    const entry = findUserEntry(sam, username);
    if (!entry) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const [, user] = entry;
    if (!user.enabled) {
      return { ok: false, code: 'ACCOUNT_DISABLED', message: 'Your account has been disabled. Please see your system administrator.' };
    }

    if (user.credentialRef) {
      const valid = await this.secretVault.verify(labId, user.credentialRef, password, machineId);
      if (!valid) {
        return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
      }
    } else if (password.length > 0) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }

    const groupSids = Object.values(sam.groups)
      .filter(g => g.members.some(m => m.toLowerCase() === user.sid.toLowerCase()))
      .map(g => g.sid);
    const tokenSids = [...new Set([user.sid, 'S-1-5-11', ...groupSids])];
    const isAdmin = tokenSids.includes('S-1-5-32-544') || user.sid.endsWith('-500');
    const computerName = (runtime.domainMembership?.computerName || def.displayName || machineId)
      .trim()
      .split('.')[0]
      .toUpperCase();

    const locked = resumeLogonId ? this.lsassSessionEngine.getCurrentInteractiveSession(labId, machineId) : null;
    if (resumeLogonId && (!locked || locked.logonId !== resumeLogonId
      || locked.authPackage !== 'NTLM' || locked.principalSid !== user.sid)) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The credentials do not match the locked session.' };
    }

    const session = locked ?? this.lsassSessionEngine.registerLogonSession({
      labId,
      machineId,
      machineName: computerName,
      username: user.name,
      domain: computerName,
      principalSid: user.sid,
      logonType: 'Interactive',
      authPackage: 'NTLM',
      logonServer: computerName,
      isAdmin
    });

    return {
      ok: true,
      session,
      principal: {
        name: user.name,
        sid: user.sid,
        domain: computerName,
        tokenSids,
        isAdmin
      }
    };
  }
}
