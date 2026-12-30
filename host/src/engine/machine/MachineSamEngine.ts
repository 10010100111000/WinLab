import type { LabRecord, LocalSamGroupRecord, LocalSamState, LocalSamUserRecord, MachineId } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { SecretVault } from '../../storage/SecretVault';
import type { LsassLogonSession, LsassSessionEngine } from '../security/LsassSessionEngine';

export type LocalSamUserView = Omit<LocalSamUserRecord, 'credentialRef'> & { hasPassword: boolean };

export interface LocalSamProjection {
  machineId: string;
  machineSid: string;
  users: LocalSamUserView[];
  groups: LocalSamGroupRecord[];
}

export type LocalUserProperties = Partial<Pick<LocalSamUserRecord,
  'fullName' | 'description' | 'enabled' | 'passwordNeverExpires' | 'mustChange' | 'cannotChange'
  | 'profilePath' | 'logonScript' | 'homeDirectory'>>;

export interface CreateLocalUserInput extends LocalUserProperties {
  name: string;
  password?: string;
}

export class LocalSamError extends Error {
  constructor(readonly code: string, message: string) { super(message); }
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
      guests: {
        id: `sam-group-${machineId}-546`,
        name: 'Guests',
        description: 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted',
        sid: 'S-1-5-32-546',
        builtIn: true,
        members: [guestSid]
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
      },
      'event-log-readers': {
        id: `sam-group-${machineId}-573`,
        name: 'Event Log Readers',
        description: 'Members of this group can read event logs from local machine',
        sid: 'S-1-5-32-573',
        builtIn: true,
        members: []
      }
    }
  };
}

function projectUser(user: LocalSamUserRecord): LocalSamUserView {
  const { credentialRef, ...properties } = user;
  return { ...properties, hasPassword: Boolean(credentialRef) };
}

function projectSam(machineId: string, sam: LocalSamState): LocalSamProjection {
  return {
    machineId,
    machineSid: sam.machineSid,
    users: Object.values(sam.users).map(projectUser).sort((a, b) => a.name.localeCompare(b.name)),
    groups: Object.values(sam.groups)
      .map(g => ({ ...g, members: [...g.members], memberNames: { ...g.memberNames } }))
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

function validateName(raw: string): string {
  const name = raw.trim();
  if (name.toLowerCase() === '__proto__' || !VALID_USERNAME_RE.test(name) || /^[.]+$/.test(name) || name.includes('@')) {
    throw new LocalSamError('InvalidArgument', `Invalid local account name: "${raw}".`);
  }
  return name;
}

function requireUser(sam: LocalSamState, name: string) {
  const entry = findUserEntry(sam, name);
  if (!entry) throw new LocalSamError('UserNotFound', `Local user "${name}" was not found.`);
  return entry;
}

function requireGroup(sam: LocalSamState, name: string) {
  const entry = findGroupEntry(sam, name);
  if (!entry) throw new LocalSamError('GroupNotFound', `Local group "${name}" was not found.`);
  return entry;
}

function checkNameAvailable(sam: LocalSamState, name: string, existingSid?: string): void {
  const user = findUserEntry(sam, name)?.[1];
  const group = findGroupEntry(sam, name)?.[1];
  if (user && user.sid !== existingSid) throw new LocalSamError('UserExists', `Local user "${name}" already exists.`);
  if (group && group.sid !== existingSid) throw new LocalSamError('GroupExists', `Local group "${name}" already exists.`);
}

function insertUser(sam: LocalSamState, machineId: MachineId, name: string, properties: LocalUserProperties): LocalSamUserRecord {
  const rid = sam.nextRid++;
  const user = {
    ...properties, enabled: properties.enabled ?? true, passwordNeverExpires: properties.passwordNeverExpires ?? true,
    name, sid: `${sam.machineSid}-${rid}`, id: `sam-user-${machineId}-${rid}`
  };
  sam.users[name.toLowerCase()] = user;
  findGroupEntry(sam, 'S-1-5-32-545')?.[1].members.push(user.sid);
  return user;
}

function resolveMemberSid(sam: LocalSamState, member: string): string {
  const localUser = findUserEntry(sam, member)?.[1];
  if (localUser) return localUser.sid;
  const sid = member.trim().toUpperCase();
  if (/^S-1-\d+(?:-\d+)+$/.test(sid) && !sid.startsWith(sam.machineSid + '-')) return sid;
  throw new LocalSamError('PrincipalNotFound', `Principal "${member}" was not found.`);
}

function removePrincipalFromGroups(sam: LocalSamState, sid: string): void {
  for (const group of Object.values(sam.groups)) {
    group.members = group.members.filter(member => member !== sid);
    if (group.memberNames) delete group.memberNames[sid];
  }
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

  async ensureDefaultSam(
    labId: string,
    machineId: MachineId,
    credential?: { username: string; password: string }
  ): Promise<LocalSamProjection> {
    const existing = (await this.repository.getLab(labId)).runtimeState.machines[machineId]?.localSam;
    if (existing) return projectSam(machineId, existing);

    const name = credential ? validateName(credential.username) : undefined;
    const credentialRef = await this.storePassword(labId, machineId, credential?.password);
    try {
      const { projection, seeded } = await this.repository.mutateLab(labId, lab => {
        const runtime = lab.runtimeState.machines[machineId];
        if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
        if (runtime.localSam) {
          return { value: { projection: projectSam(machineId, runtime.localSam), seeded: false }, changed: false };
        }
        const sam = buildDefaultSam(machineId);
        if (name) {
          const user = findUserEntry(sam, name)?.[1] ?? insertUser(sam, machineId, name, {});
          if (credentialRef) {
            user.credentialRef = credentialRef;
            user.passwordLastSet = new Date().toISOString();
          }
        }
        runtime.localSam = sam;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: { projection: projectSam(machineId, sam), seeded: true }, changed: true };
      });
      if (!seeded && credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      return projection;
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      throw error;
    }
  }

  async verifyPromotionAdministrator(labId: string, machineId: MachineId, principalSid: string, password: string): Promise<boolean> {
    const lab = await this.repository.getLab(labId);
    if (isActiveDomainController(lab, machineId)) return false;
    const user = findUserEntry(lab.runtimeState.machines[machineId]?.localSam ?? buildDefaultSam(machineId), principalSid)?.[1];
    return !!user?.enabled && /-500$/.test(user.sid) && !!user.credentialRef
      && await this.secretVault.verify(labId, user.credentialRef, password, machineId);
  }

  async getProjection(labId: string, machineId: MachineId): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    const runtime = lab.runtimeState.machines[machineId];
    if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
    return projectSam(machineId, runtime.localSam ?? buildDefaultSam(machineId));
  }

  private mutate(labId: string, machineId: MachineId, change: (sam: LocalSamState) => void): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      if (isActiveDomainController(lab, machineId)) {
        throw new LocalSamError('LOCAL_SAM_UNAVAILABLE_ON_DC', 'Local SAM is not available on a domain controller.');
      }
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId));
      change(sam);
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: projectSam(machineId, sam), changed: true };
    });
  }

  private storePassword(labId: string, machineId: MachineId, password?: string) {
    return password ? this.secretVault.create(labId, 'local-user-password', password, machineId) : undefined;
  }

  async createUser(labId: string, machineId: MachineId, input: CreateLocalUserInput): Promise<LocalSamProjection> {
    const name = validateName(input.name);
    const { name: _name, password, ...properties } = input;
    const credentialRef = await this.storePassword(labId, machineId, password);
    try {
      return await this.mutate(labId, machineId, sam => {
        checkNameAvailable(sam, name);
        const user = insertUser(sam, machineId, name, properties);
        if (credentialRef) {
          user.credentialRef = credentialRef;
          user.passwordLastSet = new Date().toISOString();
        }
      });
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      throw error;
    }
  }

  async setUserPassword(labId: string, machineId: MachineId, username: string, password: string): Promise<LocalSamProjection> {
    const credentialRef = await this.storePassword(labId, machineId, password);
    try {
      return await this.mutate(labId, machineId, sam => {
        const [, user] = requireUser(sam, username);
        if (credentialRef) user.credentialRef = credentialRef;
        else delete user.credentialRef;
        user.passwordLastSet = new Date().toISOString();
        user.mustChange = false;
      });
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      throw error;
    }
  }

  updateUser(labId: string, machineId: MachineId, username: string, properties: LocalUserProperties) {
    const patch = Object.fromEntries(Object.entries(properties).filter(([, value]) => value !== undefined));
    return this.mutate(labId, machineId, sam => { Object.assign(requireUser(sam, username)[1], patch); });
  }

  setUserEnabled(labId: string, machineId: MachineId, username: string, enabled: boolean) {
    return this.updateUser(labId, machineId, username, { enabled });
  }

  renameUser(labId: string, machineId: MachineId, username: string, newName: string) {
    const name = validateName(newName);
    return this.mutate(labId, machineId, sam => {
      const [key, user] = requireUser(sam, username);
      checkNameAvailable(sam, name, user.sid);
      delete sam.users[key];
      user.name = name;
      sam.users[name.toLowerCase()] = user;
    });
  }

  deleteUser(labId: string, machineId: MachineId, username: string) {
    return this.mutate(labId, machineId, sam => {
      const [key, user] = requireUser(sam, username);
      if (user.sid.endsWith('-500') || user.sid.endsWith('-501')) {
        throw new LocalSamError('AccessDenied', `Built-in account "${user.name}" cannot be deleted.`);
      }
      delete sam.users[key];
      removePrincipalFromGroups(sam, user.sid);
    });
  }

  createGroup(labId: string, machineId: MachineId, groupName: string, description: string, members: string[] = []) {
    const name = validateName(groupName);
    return this.mutate(labId, machineId, sam => {
      checkNameAvailable(sam, name);
      const memberSids = members.map(member => resolveMemberSid(sam, member));
      const rid = sam.nextRid++;
      sam.groups[name.toLowerCase()] = {
        id: `sam-group-${machineId}-${rid}`, sid: `${sam.machineSid}-${rid}`,
        name, description, builtIn: false, members: [...new Set(memberSids)]
      };
    });
  }

  updateGroup(labId: string, machineId: MachineId, groupName: string, description: string) {
    return this.mutate(labId, machineId, sam => { requireGroup(sam, groupName)[1].description = description; });
  }

  renameGroup(labId: string, machineId: MachineId, groupName: string, newName: string) {
    const name = validateName(newName);
    return this.mutate(labId, machineId, sam => {
      const [key, group] = requireGroup(sam, groupName);
      if (group.builtIn) throw new LocalSamError('AccessDenied', 'A built-in group cannot be renamed.');
      checkNameAvailable(sam, name, group.sid);
      delete sam.groups[key];
      group.name = name;
      sam.groups[name.toLowerCase()] = group;
    });
  }

  deleteGroup(labId: string, machineId: MachineId, groupName: string) {
    return this.mutate(labId, machineId, sam => {
      const [key, group] = requireGroup(sam, groupName);
      if (group.builtIn) throw new LocalSamError('AccessDenied', 'A built-in group cannot be deleted.');
      delete sam.groups[key];
      removePrincipalFromGroups(sam, group.sid);
    });
  }

  addGroupMember(labId: string, machineId: MachineId, groupName: string, member: string, displayName?: string) {
    return this.mutate(labId, machineId, sam => {
      const [, group] = requireGroup(sam, groupName);
      const sid = resolveMemberSid(sam, member);
      if (group.members.includes(sid)) {
        throw new LocalSamError('MemberExists', `"${member}" is already a member of "${group.name}".`);
      }
      group.members.push(sid);
      if (displayName) (group.memberNames ??= {})[sid] = displayName;
    });
  }

  removeGroupMember(labId: string, machineId: MachineId, groupName: string, member: string) {
    return this.mutate(labId, machineId, sam => {
      const [, group] = requireGroup(sam, groupName);
      const sid = resolveMemberSid(sam, member);
      if (!group.members.includes(sid)) throw new LocalSamError('MemberNotFound', `"${member}" is not a member of "${group.name}".`);
      group.members = group.members.filter(item => item !== sid);
      if (group.memberNames) delete group.memberNames[sid];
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

    let sam = runtime.localSam ?? buildDefaultSam(machineId);
    const entry = findUserEntry(sam, username);
    if (!entry) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    let [, user] = entry;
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

    const latest = await this.repository.getLab(labId);
    if (isActiveDomainController(latest, machineId)) {
      return { ok: false, code: 'LOCAL_SAM_UNAVAILABLE_ON_DC', message: 'Local SAM is not available on a domain controller.' };
    }
    sam = latest.runtimeState.machines[machineId]?.localSam ?? buildDefaultSam(machineId);
    const current = findUserEntry(sam, user.sid)?.[1];
    if (!current || current.credentialRef?.id !== user.credentialRef?.id) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    if (!current.enabled) {
      return { ok: false, code: 'ACCOUNT_DISABLED', message: 'Your account has been disabled.' };
    }
    user = current;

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
