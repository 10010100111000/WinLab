import { interactiveGroups } from '../security/InteractiveLogonPolicy';
import { clearFailures, defaultPolicy, expired, locked, meetsPasswordPolicy, passwordDates, recordFailure, tooYoung,
  type LocalAccountPolicy, type SamEnvironment } from './LocalAccountPolicy';
import type { LabRecord, LocalSamGroupRecord, LocalSamState, LocalSamUserRecord, MachineId } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { SecretVault } from '../../storage/SecretVault';
import type { LsassLogonSession, LsassSessionEngine } from '../security/LsassSessionEngine';

export type LocalSamUserView = Omit<LocalSamUserRecord, 'credentialRef' | 'passwordHistory'> & {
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

// Built-in local groups by OS profile. Windows 11 Pro ships 21; Windows
// Server 2025 ships the same set plus Storage Replica Administrators.
// Sources: iTechtics clean-install enumeration of Windows 11 Pro 26H2
// (21 groups) and Home (14); Microsoft well-known SIDs (S-1-5-32-*) for
// RIDs/descriptions. OpenSSH Users is created by the OpenSSH feature and
// carries a machine-SID RID, not a BUILTIN SID.
interface BuiltinGroupSpec { name: string; rid: number | null; description: string; workstation: boolean; server: boolean }
const BUILTIN_GROUPS: BuiltinGroupSpec[] = [
  { name: 'Access Control Assistance Operators', rid: 579, description: 'Members of this group can remotely query authorization attributes and permissions for resources on this computer.', workstation: true, server: true },
  { name: 'Administrators', rid: 544, description: 'Administrators have complete and unrestricted access to the computer/domain', workstation: true, server: true },
  { name: 'Backup Operators', rid: 551, description: 'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files', workstation: true, server: true },
  { name: 'Cryptographic Operators', rid: 569, description: 'Members are authorized to perform cryptographic operations.', workstation: true, server: true },
  { name: 'Device Owners', rid: 583, description: 'Members of this group can change system-wide settings.', workstation: true, server: true },
  { name: 'Distributed COM Users', rid: 562, description: 'Members are allowed to launch, activate and use Distributed COM objects on this machine.', workstation: true, server: true },
  { name: 'Event Log Readers', rid: 573, description: 'Members of this group can read event logs from local machine', workstation: true, server: true },
  { name: 'Guests', rid: 546, description: 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted', workstation: true, server: true },
  { name: 'Hyper-V Administrators', rid: 578, description: 'Members of this group have complete and unrestricted access to all features of Hyper-V', workstation: true, server: true },
  { name: 'IIS_IUSRS', rid: 568, description: 'Built-in group used by Internet Information Services.', workstation: true, server: true },
  { name: 'Network Configuration Operators', rid: 556, description: 'Members in this group can have some administrative privileges to manage configuration of networking features', workstation: true, server: true },
  { name: 'OpenSSH Users', rid: null, description: 'Members of this group may connect to this computer using SSH.', workstation: true, server: true },
  { name: 'Performance Log Users', rid: 559, description: 'Members of this group may schedule logging of performance counters, enable trace providers, and collect event traces both locally and via remote access to this computer', workstation: true, server: true },
  { name: 'Performance Monitor Users', rid: 558, description: 'Members of this group can access performance counter data locally and remotely', workstation: true, server: true },
  { name: 'Power Users', rid: 547, description: 'Power Users are included for backwards compatibility and possess limited administrative powers', workstation: true, server: true },
  { name: 'Remote Desktop Users', rid: 555, description: 'Members in this group are granted the right to logon remotely', workstation: true, server: true },
  { name: 'Remote Management Users', rid: 580, description: 'Members of this group can access WMI resources over management protocols (such as WS-Management via the Windows Remote Management service). This only applies to WMI namespaces that grant access to the user.', workstation: true, server: true },
  { name: 'Replicator', rid: 552, description: 'Supports file replication in a domain', workstation: true, server: true },
  { name: 'Storage Replica Administrators', rid: 582, description: 'Members of this group have complete and unrestricted access to all features of Storage Replica', workstation: false, server: true },
  { name: 'System Managed Accounts Group', rid: 581, description: 'Members of this group are managed by the system.', workstation: true, server: true },
  { name: 'User Mode Hardware Operators', rid: 584, description: 'Members of this group may operate hardware from user mode.', workstation: true, server: true },
  { name: 'Users', rid: 545, description: 'Users are prevented from making accidental or intentional system-wide changes and can run most applications', workstation: true, server: true },
];

// Workstation detection must not rely on the OS profile string alone: a
// migrated/older blueprint may carry kind without osProfileId, and treating
// that as a server would enable the built-in Administrator and seed the
// server group set on a workstation.
function isWorkstation(lab: LabRecord, machineId: MachineId): boolean {
  const def = lab.blueprint.machines[machineId];
  return def?.osProfileId === 'windows-11-workstation' || def?.kind === 'windows-workstation';
}

function buildDefaultSam(machineId: string, workstation = false): LocalSamState {
  // Generated once for this installation, persisted with the SAM.
  const machineSid = 'S-1-5-21-' + crypto.getRandomValues(new Uint32Array(3)).join('-');
  const adminSid = `${machineSid}-500`;
  const guestSid = `${machineSid}-501`;
  const initialMembers = new Map<number, string[]>([
    [544, [adminSid]], [545, ['S-1-5-4', 'S-1-5-11']], [546, [guestSid]],
    [581, [`${machineSid}-503`]]
  ]);
  return {
    machineSid,
    nextRid: 1002,
    users: Object.fromEntries([
      // Built-in accounts (RID 500/501/503/504). Workstation: all disabled
      // (OOBE creates a separate admin). Server: Administrator enabled.
      { name: 'Administrator', rid: 500, description: 'Built-in account for administering the computer/domain', enabled: !workstation },
      { name: 'Guest', rid: 501, description: 'Built-in account for guest access to the computer/domain', enabled: false },
      { name: 'DefaultAccount', rid: 503, description: 'A user account managed by the system.', enabled: false },
      { name: 'WDAGUtilityAccount', rid: 504, description: 'A user account managed and used by the system for Windows Defender Application Guard scenarios.', enabled: false }
    ].map(u => [u.name.toLowerCase(), {
      id: `sam-user-${machineId}-${u.rid}`,
      name: u.name,
      fullName: u.rid === 501 ? '' : u.name,
      description: u.description,
      sid: `${machineSid}-${u.rid}`,
      enabled: u.enabled,
      passwordNeverExpires: true
    }])),
    groups: Object.fromEntries(
      BUILTIN_GROUPS
        .filter(g => (workstation ? g.workstation : g.server))
        .map(g => {
          const sid = g.rid === null ? `${machineSid}-1001` : `S-1-5-32-${g.rid}`;
          return [g.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), {
            id: `sam-group-${machineId}-${g.rid ?? 1001}`,
            name: g.name,
            description: g.description,
            sid,
            builtIn: true,
            members: g.rid === null ? [] : initialMembers.get(g.rid) ?? []
          }];
        })
    )
  };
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
  const { credentialRef, passwordHistory: _history, ...properties } = user;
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
    hasPassword: Boolean(credentialRef)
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
  const rid = sam.nextRid++;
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
    const rid = sam.nextRid++;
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
 * Authoritative Host Local SAM engine.
 * Stores local users, local groups, and PBKDF2 password verifiers (in SecretVault),
 * and authenticates local interactive logons into LsassSessionEngine.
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
    const existing = (await this.repository.getLab(labId)).runtimeState.machines[machineId]?.localSam;
    const presetUsers = [...(credential ? [credential] : []), ...extraUsers];
    // A SAM materialised before seeding (built-ins only, no preset user)
    // is not progress: fall through and seed into it.
    const unseeded = !!existing && existing.nextRid <= 1002
      && !presetUsers.some(u => findUserEntry(existing, u.username));
    if (existing && !unseeded) {
      // Repair preset accounts whose password verifier is gone (a reset
      // clears the vault; a restored SAM can outlive it, and runas/logon
      // then fail 1326 with the correct preset password). Accounts the
      // learner renamed or deleted are left alone, and a password the
      // learner changed has a live verifier, so it is never reset here.
      const repairs: Array<{ name: string; ref: NonNullable<Awaited<ReturnType<MachineSamEngine['storePassword']>>> }> = [];
      for (const preset of presetUsers) {
        const user = findUserEntry(existing, preset.username)?.[1];
        if (!user || (!user.credentialRef && user.passwordLastSet)) continue;
        if (user.credentialRef && await this.secretVault.has(labId, user.credentialRef, machineId)) continue;
        const ref = await this.storePassword(labId, machineId, preset.password);
        if (ref) repairs.push({ name: preset.username, ref });
      }
      const missingGroups = presetGroups.some(g => !findGroupEntry(existing, g.name));
      if (!repairs.length && !missingGroups) return this.project(machineId, existing);
      const projection = await this.repository.mutateLab(labId, lab => {
        const sam = lab.runtimeState.machines[machineId]?.localSam;
        if (!sam) throw new Error(`Machine not found in Lab: ${machineId}`);
        seedPresetGroups(sam, machineId, presetGroups);
        for (const repair of repairs) {
          const user = findUserEntry(sam, repair.name)?.[1];
          if (user) {
            user.credentialRef = repair.ref;
            user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
          }
        }
        lab.runtimeState.machines[machineId].revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: this.project(machineId, sam), changed: true };
      });
      return projection;
    }

    const name = credential ? validateName(credential.username) : undefined;
    const credentialRef = await this.storePassword(labId, machineId, credential?.password);
    const extraRefs: Array<{ preset: PresetLocalUser; name: string; ref?: Awaited<ReturnType<MachineSamEngine['storePassword']>> }> = [];
    for (const extra of extraUsers) {
      extraRefs.push({ preset: extra, name: validateName(extra.username), ref: await this.storePassword(labId, machineId, extra.password) });
    }
    try {
      const { projection, seeded } = await this.repository.mutateLab(labId, lab => {
        const runtime = lab.runtimeState.machines[machineId];
        if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
        if (runtime.localSam && !unseeded) {
          return { value: { projection: this.project(machineId, runtime.localSam), seeded: false }, changed: false };
        }
        const sam = runtime.localSam ?? buildDefaultSam(machineId, isWorkstation(lab, machineId));
        if (name) {
          const user = findUserEntry(sam, name)?.[1] ?? insertUser(sam, machineId, name, {});
          // A workstation preset credential is the OOBE-created admin, never
          // a reason to enable the built-in Administrator (RID 500).
          if (!(isWorkstation(lab, machineId) && user.sid.endsWith('-500'))) user.enabled = true;
          const admins = findGroupEntry(sam, 'S-1-5-32-544')?.[1];
          if (admins && !admins.members.includes(user.sid)) admins.members.push(user.sid);
          if (credentialRef) {
            user.credentialRef = credentialRef;
            user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
          }
        }
        // Preset users (Lab 02 alice/bob ordinary; Lab 20 fixtures may
        // be disabled, carry full name/description, sit in
        // Administrators under an ordinary name, or rename a built-in
        // account by RID — the SID never changes).
        for (const extra of extraRefs) {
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
          if (extra.ref) {
            user.credentialRef = extra.ref;
            user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
          }
        }
        seedPresetGroups(sam, machineId, presetGroups);
        runtime.localSam = sam;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
        return { value: { projection: this.project(machineId, sam), seeded: true }, changed: true };
      });
      if (!seeded) {
        if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
        for (const extra of extraRefs) if (extra.ref) await this.secretVault.delete(labId, extra.ref, machineId);
      }
      return projection;
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      for (const extra of extraRefs) if (extra.ref) await this.secretVault.delete(labId, extra.ref, machineId);
      throw error;
    }
  }

  async verifyPromotionAdministrator(labId: string, machineId: MachineId, principalSid: string, password: string): Promise<boolean> {
    const lab = await this.repository.getLab(labId);
    if (isActiveDomainController(lab, machineId)) return false;
    const sam = lab.runtimeState.machines[machineId]?.localSam;
    if (!sam) return false;
    const user = findUserEntry(sam, principalSid)?.[1];
    if (!user || user.mustChange || expired(user, this.policy(machineId), this.env.now(machineId)) ||
        locked(user, this.policy(machineId), this.env.now(machineId))) return false;
    return !!user?.enabled && /-500$/.test(user.sid) && !!user.credentialRef
      && await this.secretVault.verify(labId, user.credentialRef, password, machineId);
  }

  async getProjection(labId: string, machineId: MachineId): Promise<LocalSamProjection> {
    const lab = await this.repository.getLab(labId);
    const runtime = lab.runtimeState.machines[machineId];
    if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
    if (!runtime.localSam) throw new LocalSamError('SamNotInitialized', 'Local SAM is not initialized.');
    return this.project(machineId, runtime.localSam);
  }

  private mutate(labId: string, machineId: MachineId, change: (sam: LocalSamState) => void): Promise<LocalSamProjection> {
    return this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      if (isActiveDomainController(lab, machineId)) {
        throw new LocalSamError('LOCAL_SAM_UNAVAILABLE_ON_DC', 'Local SAM is not available on a domain controller.');
      }
      const sam = runtime.localSam ?? (runtime.localSam = buildDefaultSam(machineId, isWorkstation(lab, machineId)));
      change(sam);
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: this.project(machineId, sam), changed: true };
    });
  }

  private storePassword(labId: string, machineId: MachineId, password?: string) {
    return password ? this.secretVault.create(labId, 'local-user-password', password, machineId) : undefined;
  }

  async createUser(labId: string, machineId: MachineId, input: CreateLocalUserInput): Promise<LocalSamProjection> {
    const name = validateName(input.name);
    const { name: _name, password, ...properties } = input;
    this.validateFlags(properties);
    if (password !== undefined || this.policy(machineId).minLength > 0) {
      this.validatePassword(machineId, password ?? '', name, properties.fullName);
    }
    const credentialRef = await this.storePassword(labId, machineId, password);
    try {
      return await this.mutate(labId, machineId, sam => {
        checkNameAvailable(sam, name);
        const user = insertUser(sam, machineId, name, { ...properties, passwordNeverExpires: properties.passwordNeverExpires ?? false });
        if (credentialRef) {
          user.credentialRef = credentialRef;
          user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
        }
      });
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      throw error;
    }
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
    const snapshot = (await this.repository.getLab(labId)).runtimeState.machines[machineId]?.localSam;
    if (!snapshot) throw new LocalSamError('UserNotFound', 'Local account not found.');
    const previous = verified ?? requireUser(snapshot, username)[1];
    this.validatePassword(machineId, password, previous.name, previous.fullName);
    const depth = this.policy(machineId).history;
    const prior = [...(previous.credentialRef ? [previous.credentialRef] : []), ...(previous.passwordHistory ?? [])];
    if (verified) {
      for (const ref of prior.slice(0, depth)) {
        if (await this.secretVault.verify(labId, ref, password, machineId)) {
          throw new LocalSamError('InvalidPassword', 'Choose a password not used recently.');
        }
      }
    }
    const credentialRef = await this.storePassword(labId, machineId, password);
    const retained = prior.slice(0, Math.max(0, depth - 1));
    let projection: LocalSamProjection;
    try {
      projection = await this.mutate(labId, machineId, sam => {
        const [, user] = requireUser(sam, previous.sid);
        if (user.credentialRef?.id !== previous.credentialRef?.id || user.name !== previous.name ||
            (verified && (!user.enabled || user.cannotChange || locked(user, this.policy(machineId), this.env.now(machineId))))) {
          throw new LocalSamError('AccountChanged', 'The account changed. Try again.');
        }
        if (credentialRef) user.credentialRef = credentialRef;
        else delete user.credentialRef;
        user.passwordHistory = retained;
        user.passwordLastSet = new Date(this.env.now(machineId)).toISOString();
        user.mustChange = false;
      });
    } catch (error) {
      if (credentialRef) await this.secretVault.delete(labId, credentialRef, machineId);
      throw error;
    }
    for (const ref of prior.slice(retained.length)) await this.secretVault.delete(labId, ref, machineId);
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

    const sam = runtime.localSam;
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
    const valid = user.credentialRef
      ? await this.secretVault.verify(labId, user.credentialRef, password, machineId)
      : password.length === 0;
    return this.repository.mutateLab<VerificationResult>(labId, current => {
      const machine = current.runtimeState.machines[machineId];
      const state = machine?.localSam;
      const account = state && findUserEntry(state, user.sid)?.[1];
      const invalid = { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' } as const;
      if (!state || !account || !account.enabled || account.name !== user.name ||
          account.credentialRef?.id !== user.credentialRef?.id || isActiveDomainController(current, machineId)) {
        return { value: invalid, changed: false };
      }
      const now = this.env.now(machineId);
      if (locked(account, policy, now)) return { value: denied, changed: false };
      const changed = !valid || account.badPasswordCount !== undefined || account.lockedAt !== undefined;
      if (valid) clearFailures(account);
      else recordFailure(account, policy, now);
      if (changed) {
        machine.revision += 1;
        current.metadata.runtimeRevision += 1;
      }
      if (!valid) return { value: locked(account, policy, now) ? denied : invalid, changed };
      const computerName = (machine.domainMembership?.computerName || def.displayName || machineId)
        .trim().split('.')[0].toUpperCase();
      return { value: { ok: true, user: account, sam: state, computerName }, changed };
    });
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
