import { interactiveGroups } from '../security/InteractiveLogonPolicy';
import { clearFailures, defaultPolicy, expired, locked, meetsPasswordPolicy, passwordDates, recordFailure, tooYoung,
  type LocalAccountPolicy, type SamEnvironment } from '../sam/AccountPolicy';
import { buildDefaultSam, SamDatabase } from '../sam/SamDatabase';
import { ntHashHex, verifyNtHash } from '../sam/SamCredentialStore';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { allocateRid } from '../sam/RidAllocator';
import type { LabRecord, LocalSamGroupRecord, LocalSamState, LocalSamUserRecord, MachineId } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { SecretVault } from '../../storage/SecretVault';
import type { LsassLogonSession, LsassSessionEngine } from '../security/LsassSessionEngine';

export type LocalSamUserView = Omit<LocalSamUserRecord, 'credentialRef' | 'passwordHistory' | 'ntHashHex' | 'ntPasswordHistory'> & {
  hasPassword: boolean;
  locked: boolean;
  passwordExpired: boolean;
  passwordExpires: string | null;
  passwordChangeableDate: string | null;
};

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
        | 'ACCOUNT_LOCKED'
        | 'LOGON_TYPE_NOT_GRANTED'
        | 'PASSWORD_EXPIRED'
        | 'PASSWORD_MUST_CHANGE'
        | 'MACHINE_NOT_FOUND';
      message: string;
    };

type VerificationResult = Extract<LocalLogonResult, { ok: false }> |
  { ok: true; user: LocalSamUserRecord; sam: LocalSamState; computerName: string };

const VALID_USERNAME_RE = /^[^\\/:*?"<>|+=;,[\]]{1,64}$/;

// Workstation detection must not rely on the OS profile string alone: a
// migrated/older blueprint may carry kind without osProfileId, and treating
// that as a server would enable the built-in Administrator and seed the
// server group set on a workstation.
function isWorkstation(lab: LabRecord, machineId: MachineId): boolean {
  const def = lab.blueprint.machines[machineId];
  return def?.osProfileId === 'windows-11-workstation' || def?.kind === 'windows-workstation';
}

// Built-in descriptions are canonical English SAM data. The guest GUI
// translates them at render time; command output (net user / net localgroup)
// must show the stored English text. Saves written before that separation
// may hold the zh-CN rendering instead, so projection maps those exact
// renderings back to the canonical text for built-in accounts/groups only.
// A description the user actually edited to other text passes through.
const ZH_BUILTIN_DESCRIPTIONS: Record<string, string> = {
  '管理计算机(域)的内置帐户': 'Built-in account for administering the computer/domain',
  '供来宾访问计算机或访问域的内置帐户': 'Built-in account for guest access to the computer/domain',
  '管理员对计算机/域有不受限制的完全访问权': 'Administrators have complete and unrestricted access to the computer/domain',
  '用户无法进行有意或无意的全系统更改': 'Users are prevented from making accidental or intentional system-wide changes',
  '按默认值，来宾跟用户组成员有同等访问权，但来宾帐户的限制更多': 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted',
  '默认情况下，来宾对计算机的访问权限与 Users 组成员相同，但来宾帐户的限制更多': 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted',
  '此组中的成员被授予远程登录的权限': 'Members in this group are granted the right to logon remotely',
  '备份操作员为了备份或还原文件可替代安全限制': 'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files',
  '此组中的成员可以读取本地计算机上的事件日志': 'Members of this group can read event logs from local machine'
};
const canonicalDescription = (description?: string) =>
  description && ZH_BUILTIN_DESCRIPTIONS[description] ? ZH_BUILTIN_DESCRIPTIONS[description] : description;

function projectUser(user: LocalSamUserRecord, policy: LocalAccountPolicy, now: number): LocalSamUserView {
  const { credentialRef, passwordHistory: _history, ntHashHex, ntPasswordHistory: _ntHistory, ...properties } = user;
  const dates = passwordDates(user, policy);
  const builtIn = /-(500|501|503|504)$/.test(user.sid);
  return {
    ...properties,
    ...(builtIn ? { description: canonicalDescription(properties.description) } : {}),
    ...(user.sid.endsWith('-501') && properties.fullName === '来宾' ? { fullName: '' } : {}),
    locked: locked(user, policy, now),
    passwordExpired: expired(user, policy, now),
    passwordExpires: dates.expires === null ? null : new Date(dates.expires).toISOString(),
    passwordChangeableDate: dates.changeable === null ? null : new Date(dates.changeable).toISOString(),
    hasPassword: Boolean(credentialRef || ntHashHex)
  };
}

function projectSam(machineId: string, sam: LocalSamState, policy: LocalAccountPolicy, now: number): LocalSamProjection {
  return {
    machineId,
    machineSid: sam.machineSid,
    users: Object.values(sam.users).map(user => projectUser(user, policy, now)).sort((a, b) => a.name.localeCompare(b.name)),
    groups: Object.values(sam.groups)
      .map(g => ({
        ...g,
        ...(g.builtIn ? { description: canonicalDescription(g.description) ?? g.description } : {}),
        members: [...g.members], memberNames: { ...g.memberNames }
      }))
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
  const rid = allocateRid(sam);
  const user = {
    ...properties, enabled: properties.enabled ?? true, passwordNeverExpires: properties.passwordNeverExpires ?? true,
    name, sid: `${sam.machineSid}-${rid}`, id: `sam-user-${machineId}-${rid}`
  };
  sam.users[name.toLowerCase()] = user;
  findGroupEntry(sam, 'S-1-5-32-545')?.[1].members.push(user.sid);
  return user;
}

export interface PresetLocalUser {
  username: string;
  password: string;
  administrator?: boolean;
  fullName?: string;
  description?: string;
  enabled?: boolean;
  builtInRid?: number;
}

export interface PresetLocalGroup {
  name: string;
  description?: string;
  members?: string[];
}

/** Seed preset local groups (Lab 04 ResearchReaders/ResearchEditors).
 *  Only a group that does not exist yet is created, with its preset
 *  members resolved by username; an existing group is left exactly as
 *  the learner left it (membership edits are lab progress, never
 *  repaired back). Returns true when a group was created. */
function seedPresetGroups(sam: LocalSamState, machineId: MachineId, groups: PresetLocalGroup[]): boolean {
  let created = false;
  for (const preset of groups) {
    const name = validateName(preset.name);
    const memberSids = (preset.members ?? [])
      .map(member => findUserEntry(sam, member)?.[1].sid)
      .filter((sid): sid is string => !!sid);
    const existing = findGroupEntry(sam, name)?.[1];
    if (existing) {
      // Preset membership in a built-in group (e.g. alice in Remote
      // Desktop Users, Lab 22) merges into the existing group.
      for (const sid of memberSids)
        if (!existing.members.includes(sid)) { existing.members.push(sid); created = true; }
      continue;
    }
    if (findUserEntry(sam, name)) continue;
    const rid = allocateRid(sam);
    sam.groups[name.toLowerCase()] = {
      id: `sam-group-${machineId}-${rid}`, sid: `${sam.machineSid}-${rid}`,
      name, description: preset.description ?? '', builtIn: false,
      members: [...new Set(memberSids)]
    };
    created = true;
  }
  return created;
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
 * Authoritative Host Local SAM engine (SAMR surface).
 * The account database lives in the machine's SAM hive container
 * (HKLM\SAM) via SamDatabase; new passwords are NT hashes inside that
 * container. Legacy PBKDF2 verifiers in SecretVault only remain until the
 * original password is presented, then upgrade. LabRecord.localSam is a
 * read-time projection for legacy consumers, never the authority.
 */
export class MachineSamEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault,
    private readonly lsassSessionEngine: LsassSessionEngine,
    private readonly env: SamEnvironment = { now: Date.now, policy: () => ({}) }
  ) {}

  private policy(machineId: string): LocalAccountPolicy {
    return { ...defaultPolicy, ...this.env.policy(machineId) };
  }

  private project(machineId: string, sam: LocalSamState): LocalSamProjection {
    return projectSam(machineId, sam, this.policy(machineId), this.env.now(machineId));
  }

  private database(machineId: string): SamDatabase {
    const machine = this.env.machine?.(machineId);
    if (!machine) throw new LocalSamError('SamNotInitialized',
      `Local SAM hive is not available for machine ${machineId}.`);
    const registry = ensureRegistryState(machine);
    return new SamDatabase(registry.sam, () => machine.markPluginStateDirty(),
      () => this.env.now(machineId));
  }

  /** Load the account database from the SAM hive container. A pre-M2
   * LabRecord.localSam is imported once when the container is still empty. */
  private loadSam(lab: LabRecord, machineId: MachineId): LocalSamState | null {
    const database = this.database(machineId);
    const stored = database.load();
    if (stored) return stored;
    const legacy = lab.runtimeState.machines[machineId]?.localSam;
    if (!legacy) return null;
    const imported = structuredClone(legacy);
    database.save(imported);
    return imported;
  }

  private saveSam(machineId: MachineId, sam: LocalSamState): void {
    this.database(machineId).save(sam);
  }

  private validateFlags(user: LocalUserProperties) {
    if (user.mustChange && (user.cannotChange || user.passwordNeverExpires)) {
      throw new LocalSamError('InvalidArgument', 'A required password change conflicts with these account settings.');
    }
  }

  private validatePassword(machineId: string, password: string, name: string, fullName?: string) {
    if (!meetsPasswordPolicy(password, name, fullName, this.policy(machineId))) {
      throw new LocalSamError('InvalidPassword', 'The password does not meet the password policy requirements.');
    }
  }

  async ensureDefaultSam(
    labId: string,
    machineId: MachineId,
    credential?: PresetLocalUser,
    extraUsers: PresetLocalUser[] = [],
    presetGroups: PresetLocalGroup[] = []
  ): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    const existing = this.loadSam(lab, machineId);
    const presetUsers = [...(credential ? [credential] : []), ...extraUsers];
    // A SAM materialised before seeding (built-ins only, no preset user)
    // is not progress: fall through and seed into it.
    const unseeded = !!existing && existing.nextRid <= 1002
      && !presetUsers.some(u => findUserEntry(existing, u.username));
    if (existing && !unseeded) {
      // Repair preset accounts whose credential material is gone (a reset
      // clears the vault; a restored SAM can outlive a legacy PBKDF2
      // verifier, and runas/logon then fail 1326 with the correct preset
      // password). Accounts the learner renamed or deleted are left alone,
      // and a password the learner changed has live material, so it is
      // never reset here. Repairs write an NT hash into the SAM container.
      const repairs: Array<{ name: string; password: string }> = [];
      for (const preset of presetUsers) {
        const user = findUserEntry(existing, preset.username)?.[1];
        if (!user || user.ntHashHex) continue;
        if (!user.credentialRef && user.passwordLastSet) continue;
        if (user.credentialRef && await this.secretVault.has(labId, user.credentialRef, machineId)) continue;
        repairs.push({ name: preset.username, password: preset.password });
      }
      const missingGroups = presetGroups.some(g => !findGroupEntry(existing, g.name));
      if (!repairs.length && !missingGroups) return this.project(machineId, existing);
      return this.repository.mutateLab(labId, current => {
        const sam = this.loadSam(current, machineId);
        if (!sam) throw new Error(`Machine not found in Lab: ${machineId}`);
        seedPresetGroups(sam, machineId, presetGroups);
        for (const repair of repairs) {
          const user = findUserEntry(sam, repair.name)?.[1];
          if (user) {
            user.ntHashHex = ntHashHex(repair.password);
            delete user.credentialRef;
            user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
          }
        }
        this.saveSam(machineId, sam);
        current.runtimeState.machines[machineId].revision += 1;
        current.metadata.runtimeRevision += 1;
        return { value: this.project(machineId, sam), changed: true };
      });
    }

    const name = credential ? validateName(credential.username) : undefined;
    const extras = extraUsers.map(extra => ({ preset: extra, name: validateName(extra.username) }));
    return this.repository.mutateLab(labId, current => {
      const runtime = current.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const stored = this.loadSam(current, machineId);
      if (stored && !unseeded) {
        return { value: this.project(machineId, stored), changed: false };
      }
      const sam = stored ?? buildDefaultSam(machineId, isWorkstation(current, machineId));
      if (name) {
        const user = findUserEntry(sam, name)?.[1] ?? insertUser(sam, machineId, name, {});
        // A workstation preset credential is the OOBE-created admin, never
        // a reason to enable the built-in Administrator (RID 500).
        if (!(isWorkstation(current, machineId) && user.sid.endsWith('-500'))) user.enabled = true;
        const admins = findGroupEntry(sam, 'S-1-5-32-544')?.[1];
        if (admins && !admins.members.includes(user.sid)) admins.members.push(user.sid);
        if (credential?.password) {
          user.ntHashHex = ntHashHex(credential.password);
          delete user.credentialRef;
          user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
        }
      }
      // Preset users (Lab 02 alice/bob ordinary; Lab 20 fixtures may
      // be disabled, carry full name/description, sit in
      // Administrators under an ordinary name, or rename a built-in
      // account by RID — the SID never changes).
      for (const extra of extras) {
        let user: LocalSamUserRecord;
        if (extra.preset.builtInRid) {
          const entry = Object.entries(sam.users)
            .find(([, u]) => u.sid.endsWith(`-${extra.preset.builtInRid}`));
          if (!entry) continue;
          delete sam.users[entry[0]];
          user = entry[1];
          user.name = extra.name;
          sam.users[extra.name.toLowerCase()] = user;
        } else {
          user = findUserEntry(sam, extra.name)?.[1] ?? insertUser(sam, machineId, extra.name, {});
        }
        user.enabled = extra.preset.enabled ?? true;
        if (extra.preset.fullName !== undefined) user.fullName = extra.preset.fullName;
        if (extra.preset.description !== undefined) user.description = extra.preset.description;
        if (extra.preset.administrator) {
          const admins = findGroupEntry(sam, 'S-1-5-32-544')?.[1];
          if (admins && !admins.members.includes(user.sid)) admins.members.push(user.sid);
        }
        if (extra.preset.password) {
          user.ntHashHex = ntHashHex(extra.preset.password);
          delete user.credentialRef;
          user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
        }
      }
      seedPresetGroups(sam, machineId, presetGroups);
      this.saveSam(machineId, sam);
      runtime.revision += 1;
      current.metadata.runtimeRevision += 1;
      return { value: this.project(machineId, sam), changed: true };
    });
  }

  async verifyPromotionAdministrator(labId: string, machineId: MachineId, principalSid: string, password: string): Promise<boolean> {
    const lab = await this.repository.getLab(labId);
    if (isActiveDomainController(lab, machineId)) return false;
    const sam = this.loadSam(lab, machineId);
    if (!sam) return false;
    const user = findUserEntry(sam, principalSid)?.[1];
    if (!user || user.mustChange || expired(user, this.policy(machineId), this.env.now(machineId)) ||
        locked(user, this.policy(machineId), this.env.now(machineId))) return false;
    if (!user.enabled || !/-500$/.test(user.sid)) return false;
    if (user.ntHashHex) return verifyNtHash(password, user.ntHashHex);
    return !!user.credentialRef
      && await this.secretVault.verify(labId, user.credentialRef, password, machineId);
  }

  async getProjection(labId: string, machineId: MachineId): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    if (!lab.runtimeState.machines[machineId]) throw new Error(`Machine not found in Lab: ${machineId}`);
    const sam = this.loadSam(lab, machineId);
    if (!sam) throw new LocalSamError('SamNotInitialized', 'Local SAM is not initialized.');
    return this.project(machineId, sam);
  }

  private mutate(labId: string, machineId: MachineId, change: (sam: LocalSamState) => void): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      if (isActiveDomainController(lab, machineId)) {
        throw new LocalSamError('LOCAL_SAM_UNAVAILABLE_ON_DC', 'Local SAM is not available on a domain controller.');
      }
      const sam = this.loadSam(lab, machineId) ?? buildDefaultSam(machineId, isWorkstation(lab, machineId));
      change(sam);
      this.saveSam(machineId, sam);
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: this.project(machineId, sam), changed: true };
    });
  }

  async createUser(labId: string, machineId: MachineId, input: CreateLocalUserInput): Promise<LocalSamProjection> {
    const name = validateName(input.name);
    const { name: _name, password, ...properties } = input;
    this.validateFlags(properties);
    if (password !== undefined || this.policy(machineId).minLength > 0) {
      this.validatePassword(machineId, password ?? '', name, properties.fullName);
    }
    return this.mutate(labId, machineId, sam => {
      checkNameAvailable(sam, name);
      const user = insertUser(sam, machineId, name, { ...properties, passwordNeverExpires: properties.passwordNeverExpires ?? false });
      if (password) {
        user.ntHashHex = ntHashHex(password);
        user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
      }
    });
  }

  async setUserPassword(labId: string, machineId: MachineId, username: string, password: string) {
    return this.replacePassword(labId, machineId, username, password);
  }

  async changePassword(labId: string, machineId: MachineId, username: string, current: string, password: string) {
    const result = await this.verifyLocal(labId, machineId, username, current);
    if (!result.ok) throw new LocalSamError(result.code, result.message);
    const { user } = result;
    if (user.cannotChange || tooYoung(user, this.policy(machineId), this.env.now(machineId))) {
      throw new LocalSamError('AccessDenied', 'You cannot change your password at this time.');
    }
    return this.replacePassword(labId, machineId, user.sid, password, user);
  }

  private async replacePassword(labId: string, machineId: MachineId, username: string, password: string,
    verified?: LocalSamUserRecord): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    const snapshot = this.loadSam(lab, machineId);
    if (!snapshot) throw new LocalSamError('UserNotFound', 'Local account not found.');
    const previous = verified ?? requireUser(snapshot, username)[1];
    this.validatePassword(machineId, password, previous.name, previous.fullName);
    const depth = this.policy(machineId).history;
    const priorHashes = [...(previous.ntHashHex ? [previous.ntHashHex] : []),
      ...(previous.ntPasswordHistory ?? [])];
    const priorRefs = [...(previous.credentialRef ? [previous.credentialRef] : []),
      ...(previous.passwordHistory ?? [])];
    const candidateHash = password ? ntHashHex(password) : undefined;
    if (verified && depth > 0) {
      if (candidateHash && priorHashes.slice(0, depth).includes(candidateHash)) {
        throw new LocalSamError('InvalidPassword', 'Choose a password not used recently.');
      }
      for (const ref of priorRefs.slice(0, depth)) {
        if (await this.secretVault.verify(labId, ref, password, machineId)) {
          throw new LocalSamError('InvalidPassword', 'Choose a password not used recently.');
        }
      }
    }
    const retainedHashes = priorHashes.slice(0, Math.max(0, depth - 1));
    const retainedRefs = priorRefs.slice(0, Math.max(0, depth - 1 - retainedHashes.length));
    const projection = await this.mutate(labId, machineId, sam => {
      const [, user] = requireUser(sam, previous.sid);
      if (user.ntHashHex !== previous.ntHashHex ||
          user.credentialRef?.id !== previous.credentialRef?.id || user.name !== previous.name ||
          (verified && (!user.enabled || user.cannotChange || locked(user, this.policy(machineId), this.env.now(machineId))))) {
        throw new LocalSamError('AccountChanged', 'The account changed. Try again.');
      }
      // New password material is an NT hash in the SAM container; any legacy
      // PBKDF2 verifier for this account is retired, never converted.
      if (candidateHash) user.ntHashHex = candidateHash;
      else delete user.ntHashHex;
      delete user.credentialRef;
      user.ntPasswordHistory = retainedHashes;
      user.passwordHistory = retainedRefs;
      user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
      user.mustChange = false;
    });
    for (const ref of priorRefs.slice(retainedRefs.length))
      await this.secretVault.delete(labId, ref, machineId);
    return projection;
  }

  updateUser(labId: string, machineId: MachineId, username: string, properties: LocalUserProperties, unlock = false) {
    const patch = Object.fromEntries(Object.entries(properties).filter(([, value]) => value !== undefined));
    return this.mutate(labId, machineId, sam => {
      const [, user] = requireUser(sam, username);
      Object.assign(user, patch);
      this.validateFlags(user);
      if (unlock) clearFailures(user);
    });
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

  async deleteUser(labId: string, machineId: MachineId, username: string) {
    const discarded: NonNullable<LocalSamUserRecord['credentialRef']>[] = [];
    const projection = await this.mutate(labId, machineId, sam => {
      const [key, user] = requireUser(sam, username);
      if (user.sid.endsWith('-500') || user.sid.endsWith('-501')) {
        throw new LocalSamError('AccessDenied', `Built-in account "${user.name}" cannot be deleted.`);
      }
      if (user.credentialRef) discarded.push(user.credentialRef);
      discarded.push(...(user.passwordHistory ?? []));
      delete sam.users[key];
      removePrincipalFromGroups(sam, user.sid);
    });
    for (const ref of discarded) await this.secretVault.delete(labId, ref, machineId);
    return projection;
  }

  createGroup(labId: string, machineId: MachineId, groupName: string, description: string, members: string[] = []) {
    const name = validateName(groupName);
    return this.mutate(labId, machineId, sam => {
      checkNameAvailable(sam, name);
      const memberSids = members.map(member => resolveMemberSid(sam, member));
      const rid = allocateRid(sam);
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

  private async verifyLocal(labId: string, machineId: MachineId, username: string, password: string): Promise<VerificationResult> {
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

    const sam = this.loadSam(lab, machineId);
    if (!sam) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'Local SAM is not initialized.' };
    const entry = findUserEntry(sam, username);
    if (!entry) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const [, user] = entry;
    if (!user.enabled) {
      return { ok: false, code: 'ACCOUNT_DISABLED', message: 'Your account has been disabled. Please see your system administrator.' };
    }


    const policy = this.policy(machineId);
    const denied = { ok: false, code: 'ACCOUNT_LOCKED', message: 'The account is locked.' } as const;
    if (locked(user, policy, this.env.now(machineId))) return denied;
    const valid = user.ntHashHex
      ? verifyNtHash(password, user.ntHashHex)
      : user.credentialRef
        ? await this.secretVault.verify(labId, user.credentialRef, password, machineId)
        : password.length === 0;
    // Legacy PBKDF2 account presenting the original password: upgrade the
    // credential material to an NT hash in the SAM container and retire the
    // vault verifier. The PBKDF2 verifier itself is never converted.
    const legacyRef = valid && !user.ntHashHex && user.credentialRef ? user.credentialRef : undefined;
    const result = await this.repository.mutateLab<VerificationResult>(labId, current => {
      const machine = current.runtimeState.machines[machineId];
      const state = this.loadSam(current, machineId) ?? undefined;
      const account = state && findUserEntry(state, user.sid)?.[1];
      const invalid = { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' } as const;
      if (!state || !account || !account.enabled || account.name !== user.name ||
          account.ntHashHex !== user.ntHashHex ||
          account.credentialRef?.id !== user.credentialRef?.id || isActiveDomainController(current, machineId)) {
        return { value: invalid, changed: false };
      }
      const now = this.env.now(machineId);
      if (locked(account, policy, now)) return { value: denied, changed: false };
      const changed = !valid || !!legacyRef ||
        account.badPasswordCount !== undefined || account.lockedAt !== undefined;
      if (valid) clearFailures(account);
      else recordFailure(account, policy, now);
      if (legacyRef) {
        account.ntHashHex = ntHashHex(password);
        delete account.credentialRef;
      }
      if (changed) {
        this.saveSam(machineId, state);
        machine.revision += 1;
        current.metadata.runtimeRevision += 1;
      }
      if (!valid) return { value: locked(account, policy, now) ? denied : invalid, changed };
      const computerName = (machine.domainMembership?.computerName || def.displayName || machineId)
        .trim().split('.')[0].toUpperCase();
      return { value: { ok: true, user: account, sam: state, computerName }, changed };
    });
    if (legacyRef && result.ok) await this.secretVault.delete(labId, legacyRef, machineId);
    return result;
  }

  // Credential checks and non-desktop logons must not replace a desktop session.
  private async verifyAccount(labId: string, machineId: MachineId, username: string, password: string): Promise<VerificationResult> {
    const checked = await this.verifyLocal(labId, machineId, username, password);
    if (!checked.ok) return checked;
    const { user } = checked;
    if (user.mustChange) {
      return { ok: false, code: 'PASSWORD_MUST_CHANGE', message: 'Your password must be changed before signing in.' };
    }
    if (expired(user, this.policy(machineId), this.env.now(machineId))) {
      return { ok: false, code: 'PASSWORD_EXPIRED', message: 'Your password has expired.' };
    }
    return checked;
  }

  async verifyPrincipal(labId: string, machineId: MachineId, username: string, password: string) {
    const checked = await this.verifyAccount(labId, machineId, username, password);
    if (!checked.ok) return checked;
    const { user, sam, computerName } = checked;
    const tokenSids = [user.sid, 'S-1-5-11', ...Object.values(sam.groups)
      .filter(group => group.members.includes(user.sid)).map(group => group.sid)];
    return { ok: true as const, principal: { name: user.name, sid: user.sid, domain: computerName,
      tokenSids, isAdmin: tokenSids.includes('S-1-5-32-544') } };
  }

  async authenticateLocal(labId: string, machineId: MachineId, username: string, password: string,
    resumeLogonId?: string): Promise<LocalLogonResult> {
    const checked = await this.verifyAccount(labId, machineId, username, password);
    if (!checked.ok) return checked;
    const { user, sam, computerName } = checked;
    const tokenSids = interactiveGroups(user.sid, ['S-1-5-113'], Object.values(sam.groups));
    if (tokenSids.includes('S-1-5-32-544')) tokenSids.push('S-1-5-114');
    const decision = this.lsassSessionEngine.interactivePolicy.evaluate(machineId, tokenSids);
    if (!decision.ok) return decision;
    const { isAdmin } = decision;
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
      isAdmin,
      // Only the successfully verified interactive password is retained as a
      // volatile NT hash by LSASS; never write it to the SAM projection.
      localPassword: password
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
