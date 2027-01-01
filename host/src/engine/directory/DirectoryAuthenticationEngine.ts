import type { DirectoryEvent, DirectoryObjectRecord, DirectoryReplicaState, DomainState, DomainControllerState, LabRecord, SecretRef } from '../../types';
import { SecretVault } from '../../storage/SecretVault';
import type { LabRepository } from '../../storage/LabRepository';
import { checkDirectoryObjectAccess, synchronizeDirectoryUsn } from './DirectoryCore';
import { DirectoryAccessMask, DirectoryPasswordRight } from './access-check';
import { KerberosKeyVault, type KerberosKeyReference, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { accountControlVersion, isDirectoryAuthContextCurrent, localKerberosController } from './session-validation';
import { DEFAULT_ACCOUNT_LOCKOUT_POLICY, evaluateAccountLockout, recordBadPassword, type AccountLockoutPolicy, type AccountLockoutState } from './AccountLockoutPolicy';
import { decodeSecurityTemplateBase64 } from './SecurityTemplateFile';
import { denyOnlySidsFromGroups } from '../security/SecurityReferenceMonitor';

export interface DirectoryAuthContext {
  labId: string;
  callerMachineId: string;
  runtimeId: string;
  domainControllerId: string;
  domainControllerMachineId: string;
  domainControllerRuntimeId: string;
  domainId: string;
  principalObjectId: string;
  principalSid: string;
  tokenSids: string[];
  /** Token groups carrying SE_GROUP_USE_FOR_DENY_ONLY in the DC-side
   *  token for this session: derived from the PAC authorization-group
   *  attributes on a Kerberos bind, empty on a password bind where
   *  the DC builds the token from current membership. The caller
   *  machine's interactive UAC filtering does not propagate into
   *  this network-logon token, so it is never copied from there. */
  denyOnlySids: string[];
  authenticationType: 'password' | 'kerberos';
  // Host-private, never serialized to the Runtime.
  credentialRefId: string;
  accountControlVersion: number;
  sessionId: string;
  issuedAt: number;
  expiresAt: number;
}

export interface DirectoryAuthSession {
  sessionId: string;
  principalSid: string;
  principalName: string;
  domainDnsName: string;
  tokenSids: string[];
  expiresAt: number;
  authenticationType: 'password' | 'kerberos';
  domainNetbiosName: string;
  primaryGroupSid?: string;
}

export type DirectoryAuthenticationFailure = { ok: false; code: string; message: string };
export type DirectoryAuthenticationResult = { ok: true; session: DirectoryAuthSession } | DirectoryAuthenticationFailure;
export type DirectoryPasswordProvisionResult =
  | { ok: true; result: { userObjectId: string; credentialRef: SecretRef } }
  | DirectoryAuthenticationFailure;

type PasswordOperation = 'bootstrap' | 'reset' | 'change';
type PasswordTarget = { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState; user: DirectoryObjectRecord };

const ACCOUNT_DISABLED = 0x0002;
const SECURITY_ENABLED = 0x80000000;
const MAX_GROUP_DEPTH = 32;
const DEFAULT_SESSION_TTL = 30 * 60 * 1000;

function integerAttribute(object: DirectoryObjectRecord, name: string): number | null {
  const value = object.attributes[name]?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}
function stringAttribute(object: DirectoryObjectRecord, name: string): string | null {
  const value = object.attributes[name]?.find(item => item.type === 'string');
  return value?.type === 'string' ? value.value : null;
}

function resolveUser(lab: LabRecord, identity: string, selectedDomainControllerId?: string) {
  const normalized = identity.trim().toLowerCase();
  if (!normalized) return null;
  const selected = selectedDomainControllerId
    ? lab.runtimeState.domainControllers[selectedDomainControllerId]
    : undefined;
  if (selectedDomainControllerId && !selected) return null;
  for (const domain of Object.values(lab.runtimeState.domains)) {
    let accountName = normalized;
    const separator = normalized.indexOf('\\');
    if (separator >= 0) {
      const qualifier = normalized.slice(0, separator);
      if (qualifier !== domain.netbiosName.toLowerCase() && qualifier !== domain.dnsName.toLowerCase()) continue;
      accountName = normalized.slice(separator + 1);
      if (!accountName) continue;
    }
    const dc = selected || Object.values(lab.runtimeState.domainControllers).find(item =>
      item.domainId === domain.id && item.promotionState === 'active' && item.ntdsServiceState === 'running'
    );
    if (!dc || dc.domainId !== domain.id || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running') continue;
    const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
      item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable'
    );
    if (!replica) continue;
    const user = Object.values(replica.objects).find(object => {
      if (object.lifecycle !== 'live' || !object.objectClasses.includes('user') || object.objectClasses.includes('computer')) return false;
      return [stringAttribute(object, 'sAMAccountName'), stringAttribute(object, 'userPrincipalName'), object.distinguishedName]
        .some(value => value?.toLowerCase() === accountName);
    });
    if (user) return { domain, replica, user, dc };
    if (selectedDomainControllerId) return null;
  }
  return null;
}

export function buildTokenSids(
  lab: LabRecord, user: DirectoryObjectRecord, domainSid: string, replicaId?: string
): string[] {
  // Authentication must expand group membership from the replica used by the selected DC.
  // Never silently fall back to another DC when a caller selected a specific replica.
  const replica = replicaId
    ? lab.runtimeState.directoryReplicas[replicaId]
    : Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[user.id]);
  if (!replica || replica.objects[user.id]?.lifecycle !== 'live') return [];
  const sids = new Set<string>(['S-1-1-0', 'S-1-5-11', 'S-1-5-4']);
  if (user.objectSid) sids.add(user.objectSid);
  const pending: Array<{ groupId: string; depth: number }> = [];
  const primaryRid = integerAttribute(user, 'primaryGroupID');
  if (primaryRid != null) {
    const primary = Object.values(replica.objects).find(item =>
      item.lifecycle === 'live' && item.objectClasses.includes('group') && item.objectSid === domainSid + '-' + primaryRid
    );
    if (primary) pending.push({ groupId: primary.id, depth: 0 });
  }
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind === 'member' && link.targetObjectId === user.id) pending.push({ groupId: link.sourceObjectId, depth: 0 });
  }
  const visited = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visited.has(current.groupId) || current.depth > MAX_GROUP_DEPTH) continue;
    visited.add(current.groupId);
    const group = replica.objects[current.groupId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    const groupType = integerAttribute(group, 'groupType');
    if (groupType == null || (((groupType >>> 0) & SECURITY_ENABLED) === 0)) continue;
    if (group.objectSid) sids.add(group.objectSid);
    for (const link of Object.values(replica.linkedValues)) {
      if (link.kind === 'member' && link.targetObjectId === group.id) {
        pending.push({ groupId: link.sourceObjectId, depth: current.depth + 1 });
      }
    }
  }
  return [...sids].filter(Boolean).sort();
}

// One-shot Host-private credential proof. Never a client logon session.
export interface JoinCredentialProof {
  principalObjectId: string;
  principalSid: string;
  tokenSids: string[];
  /** Password proof: the DC-side token is built from membership, so
   *  no group is deny-only. */
  denyOnlySids: string[];
  credentialRefId: string;
  controlVersion: number;
}
export function resolveJoinPrincipal(lab: LabRecord, domainId: string, dcId: string, identity: string): {
  proof: JoinCredentialProof; reference: SecretRef
} | null {
  const domain = lab.runtimeState.domains[domainId];
  const dc = lab.runtimeState.domainControllers[dcId];
  if (!domain || !dc || dc.domainId !== domainId) return null;
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(r =>
    r.domainControllerId === dcId && r.partitionId === domain.namingContextPartitionId && r.mode === 'writable');
  if (!replica) return null;
  let normalized = identity.trim().toLowerCase();
  const slash = normalized.indexOf('\\');
  if (slash !== -1) {
    if (normalized.slice(0, slash) !== domain.netbiosName.toLowerCase()) return null;
    normalized = normalized.slice(slash + 1);
  }
  if (!normalized) return null;
  const users = Object.values(replica.objects).filter(o =>
    o.lifecycle === 'live' && o.objectClasses.includes('user') && !o.objectClasses.includes('computer') &&
    [stringAttribute(o, 'sAMAccountName'), stringAttribute(o, 'userPrincipalName'), o.distinguishedName]
      .some(value => value?.toLowerCase() === normalized));
  if (users.length !== 1) return null;
  const user = users[0];
  const uac = integerAttribute(user, 'userAccountControl');
  if (uac === null || (uac & ACCOUNT_DISABLED) !== 0 || !user.objectSid || user.credentialRef?.purpose !== 'directory-user-password') return null;
  return { reference: user.credentialRef, proof: {
    principalObjectId: user.id, principalSid: user.objectSid,
    tokenSids: buildTokenSids(lab, user, domain.domainSid, replica.id), denyOnlySids: [],
    credentialRefId: user.credentialRef.id,
    controlVersion: accountControlVersion(replica, user)
  } };
}

export interface DomainPasswordPolicy {
  minimumPasswordLength: number;
  passwordComplexityEnabled: boolean;
  maximumPasswordAgeDays: number;
  minimumPasswordAgeDays: number;
  passwordHistoryCount: number;
  reversibleEncryptionEnabled: boolean;
  lockoutThreshold: number;
  lockoutDurationMinutes: number;
  lockoutObservationWindowMinutes: number;
}

export const DEFAULT_DOMAIN_PASSWORD_POLICY: Readonly<DomainPasswordPolicy> = Object.freeze({
  minimumPasswordLength: 7,
  passwordComplexityEnabled: true,
  maximumPasswordAgeDays: 42,
  minimumPasswordAgeDays: 1,
  passwordHistoryCount: 24,
  reversibleEncryptionEnabled: false,
  lockoutThreshold: DEFAULT_ACCOUNT_LOCKOUT_POLICY.threshold,
  lockoutDurationMinutes: DEFAULT_ACCOUNT_LOCKOUT_POLICY.durationMs / 60000,
  lockoutObservationWindowMinutes: DEFAULT_ACCOUNT_LOCKOUT_POLICY.observationWindowMs / 60000
});

function readDomainSystemAccessSettings(
  lab: LabRecord, domain: DomainState, domainControllerId: string
): Map<string, string> {
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
    item.domainControllerId === domainControllerId
      && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
  const sysvol = lab.runtimeState.sysvolReplicas[domainControllerId];
  const effective = new Map<string, string>();
  if (!replica || !sysvol) return effective;
  const links = Object.values(replica.linkedValues)
    .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === domain.rootObjectId
      && ((link.options || 0) & 1) === 0)
    .sort((a, b) => (b.order || 0) - (a.order || 0));
  for (const link of links) {
    const gpo = replica.objects[link.targetObjectId];
    if (!gpo || gpo.lifecycle !== 'live') continue;
    const flags = integerAttribute(gpo, 'flags') ?? 0;
    if ((flags & 2) !== 0 || !gpo.objectGuid) continue;
    const guid = '{' + gpo.objectGuid.toUpperCase() + '}';
    const expectedPath = ('Policies/' + guid + '/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf').toLowerCase();
    const files = Object.values(sysvol.files).filter(item => item.path.toLowerCase() === expectedPath);
    if (files.length !== 1 || !files[0].contentBase64) continue;
    let entries;
    try { entries = decodeSecurityTemplateBase64(files[0].contentBase64); }
    catch { continue; }
    for (const entry of entries) {
      if (entry.section.toLowerCase() === 'system access') effective.set(entry.name.toLowerCase(), entry.value);
    }
  }
  return effective;
}

export function resolveDomainPasswordPolicy(
  lab: LabRecord, domain: DomainState, domainControllerId: string
): DomainPasswordPolicy {
  const effective = readDomainSystemAccessSettings(lab, domain, domainControllerId);
  const read = (name: string, fallback: number, min: number, max: number): number => {
    const raw = effective.get(name.toLowerCase());
    if (raw === undefined || !/^\d+$/.test(raw)) return fallback;
    const value = Number(raw);
    return Number.isSafeInteger(value) && value >= min && value <= max ? value : fallback;
  };
  const maxAge = read('MaximumPasswordAge', DEFAULT_DOMAIN_PASSWORD_POLICY.maximumPasswordAgeDays, 0, 999);
  let minAge = read('MinimumPasswordAge', DEFAULT_DOMAIN_PASSWORD_POLICY.minimumPasswordAgeDays, 0, 998);
  if (maxAge > 0 && minAge >= maxAge) minAge = DEFAULT_DOMAIN_PASSWORD_POLICY.minimumPasswordAgeDays;
  return {
    minimumPasswordLength: read('MinimumPasswordLength', DEFAULT_DOMAIN_PASSWORD_POLICY.minimumPasswordLength, 0, 128),
    passwordComplexityEnabled: read('PasswordComplexity', 1, 0, 1) === 1,
    maximumPasswordAgeDays: maxAge,
    minimumPasswordAgeDays: minAge,
    passwordHistoryCount: read('PasswordHistorySize', DEFAULT_DOMAIN_PASSWORD_POLICY.passwordHistoryCount, 0, 24),
    reversibleEncryptionEnabled: read('ClearTextPassword', 0, 0, 1) === 1,
    lockoutThreshold: read('LockoutBadCount', DEFAULT_DOMAIN_PASSWORD_POLICY.lockoutThreshold, 0, 999),
    lockoutDurationMinutes: read('LockoutDuration', DEFAULT_DOMAIN_PASSWORD_POLICY.lockoutDurationMinutes, 0, 99999),
    lockoutObservationWindowMinutes: read('ResetLockoutCount', DEFAULT_DOMAIN_PASSWORD_POLICY.lockoutObservationWindowMinutes, 1, 99999)
  };
}

export function resolveDomainAccountLockoutPolicy(
  lab: LabRecord, domain: DomainState, domainControllerId: string
): AccountLockoutPolicy {
  const policy = resolveDomainPasswordPolicy(lab, domain, domainControllerId);
  return {
    threshold: policy.lockoutThreshold,
    durationMs: policy.lockoutDurationMinutes * 60 * 1000,
    observationWindowMs: policy.lockoutObservationWindowMinutes * 60 * 1000
  };
}

export function validateDomainPassword(
  password: string, user: DirectoryObjectRecord, policy: DomainPasswordPolicy
): string | null {
  if (Array.from(password).length < Math.max(1, policy.minimumPasswordLength)) {
    return 'The password does not meet the effective domain minimum password length.';
  }
  if (policy.reversibleEncryptionEnabled) {
    return 'The effective domain policy enables reversible password storage, which this simulator does not implement.';
  }
  if (!policy.passwordComplexityEnabled) return null;
  const sam = stringAttribute(user, 'sAMAccountName') || user.rdnValue;
  if (sam.length >= 3 && password.toLowerCase().includes(sam.toLowerCase())) {
    return 'The password cannot contain the account name when domain password complexity is enabled.';
  }
  const displayName = stringAttribute(user, 'displayName') || '';
  const nameParts = displayName.split(/[^A-Za-z0-9]+/).filter(part => part.length >= 3);
  if (nameParts.some(part => password.toLowerCase().includes(part.toLowerCase()))) {
    return 'The password cannot contain a part of the display name when domain password complexity is enabled.';
  }
  const categories = [
    /[A-Z]/.test(password), /[a-z]/.test(password),
    /[0-9]/.test(password), /[^A-Za-z0-9]/.test(password)
  ].filter(Boolean).length;
  return categories >= 3 ? null
    : 'The password must use characters from at least three of four character categories.';
}

export function isDomainPasswordExpired(
  user: DirectoryObjectRecord, policy: DomainPasswordPolicy, now: number
): boolean {
  if (policy.maximumPasswordAgeDays <= 0
    || ((integerAttribute(user, 'userAccountControl') ?? 0) & 0x10000) !== 0) return false;
  const lastSet = user.passwordLastSetAt ?? 0;
  return lastSet <= 0 || now - lastSet >= policy.maximumPasswordAgeDays * 24 * 60 * 60 * 1000;
}

export class DirectoryAuthenticationEngine {
  private readonly sessions = new Map<string, DirectoryAuthContext>();
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault,
    private readonly now: () => number = () => Date.now(),
    private readonly sessionTtlMs: number = DEFAULT_SESSION_TTL,
    private readonly kerberosKeyVault: KerberosKeyVault = new KerberosKeyVault(),
    private readonly accountLockoutPolicy?: AccountLockoutPolicy
  ) {}

  private async updateAccountLockout(
    labId: string, domainId: string, dcId: string, userId: string,
    update: (state: AccountLockoutState) => AccountLockoutState
  ): Promise<AccountLockoutState | null> {
    return this.repository.mutateLab(labId, lab => {
      const domain = lab.runtimeState.domains[domainId];
      const replica = domain && Object.values(lab.runtimeState.directoryReplicas).find(item =>
        item.domainControllerId === dcId && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
      const user = replica?.objects[userId];
      if (!replica || !user || user.lifecycle !== 'live') return { value: null, changed: false };
      const read = (name: string) => integerAttribute(user, name) ?? 0;
      const previous: AccountLockoutState = {
        badPwdCount: read('badPwdCount'),
        badPasswordTime: read('badPasswordTime'),
        lockoutTime: read('lockoutTime')
      };
      const next = update(previous);
      const changed = previous.badPwdCount !== next.badPwdCount
        || previous.badPasswordTime !== next.badPasswordTime || previous.lockoutTime !== next.lockoutTime;
      if (!changed) return { value: previous, changed: false };
      for (const [name, value] of Object.entries({
        badPwdCount: next.badPwdCount,
        badPasswordTime: next.badPasswordTime,
        lockoutTime: next.lockoutTime
      })) {
        user.attributes[name] = [{ type: 'integer', value }];
        const key = user.id + ':' + name.toLowerCase();
        const prior = replica.attributeReplicationMetadata[key];
        const usn = replica.highestCommittedUsn + 1;
        replica.attributeReplicationMetadata[key] = {
          objectId: user.id, attributeName: name, version: (prior?.version || 0) + 1,
          originatingChangeTime: this.now(), originatingInvocationId: replica.invocationId,
          originatingUsn: usn, localUsn: usn
        };
        replica.highestCommittedUsn = usn;
        user.usnChanged = usn;
      }
      user.modifiedAt = this.now();
      replica.revision += 1;
      lab.runtimeState.directoryRevision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: next, changed: true };
    });
  }

  // Preparation only: not LDAP bind, Kerberos, or remote domain logon.
  async verifyJoinCredentials(lab: LabRecord, domainId: string, dcId: string, identity: string, password: string): Promise<JoinCredentialProof | null> {
    if (typeof password !== 'string' || !password.length || password.length > 1024) return null;
    const principal = resolveJoinPrincipal(lab, domainId, dcId, identity);
    if (!principal || !await this.secretVault.verify(lab.metadata.id, principal.reference, password)) return null;
    return principal.proof;
  }

  async setPassword(
    labId: string, callerMachineId: string, runtimeId: string,
    userObjectId: string | undefined, password: string, expectedRevision: number,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryPasswordProvisionResult> {
    return this.writePassword('bootstrap', labId, callerMachineId, runtimeId, userObjectId,
      password, expectedRevision, correlationId);
  }

  async prepareForestAdministrator(
    labId: string, callerMachineId: string, runtimeId: string, password: string, expectedRevision: number,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryPasswordProvisionResult> {
    return this.writePassword('bootstrap', labId, callerMachineId, runtimeId, undefined,
      password, expectedRevision, correlationId, undefined, undefined, true);
  }

  async resetPassword(
    labId: string, callerMachineId: string, runtimeId: string, sessionId: string,
    userObjectId: string, password: string, expectedRevision: number,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryPasswordProvisionResult> {
    return this.writePassword('reset', labId, callerMachineId, runtimeId, userObjectId,
      password, expectedRevision, correlationId, sessionId);
  }

  async changePassword(
    labId: string, callerMachineId: string, runtimeId: string, sessionId: string,
    oldPassword: string, password: string, expectedRevision: number,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryPasswordProvisionResult> {
    return this.writePassword('change', labId, callerMachineId, runtimeId, undefined,
      password, expectedRevision, correlationId, sessionId, oldPassword);
  }

  private async writePassword(
    operation: PasswordOperation, labId: string, callerMachineId: string, runtimeId: string,
    userObjectId: string | undefined, password: string, expectedRevision: number, correlationId: string,
    sessionId?: string, oldPassword?: string, preparingForest = false
  ): Promise<DirectoryPasswordProvisionResult> {
    if (typeof password !== 'string' || password.length < 1 || password.length > 1024) {
      return { ok: false, code: 'PASSWORD_POLICY_VIOLATION', message: 'The password must contain between 1 and 1024 characters.' };
    }
    const validate = (lab: LabRecord): PasswordTarget | DirectoryAuthenticationFailure => {
      if (lab.runtimeState.directoryRevision !== expectedRevision) {
        return { ok: false, code: 'DIRECTORY_REVISION_CONFLICT', message: 'The Directory changed since the caller loaded it.' };
      }
      const dc = Object.values(lab.runtimeState.domainControllers).find(item =>
        item.machineId === callerMachineId && (preparingForest
          ? item.promotionState === 'provisioning'
          : item.promotionState === 'active' && item.ntdsServiceState === 'running'));
      const machine = lab.runtimeState.machines[callerMachineId];
      const facts = lab.runtimeState.machineCapabilities[callerMachineId];
      if (!dc || machine?.powerState !== 'running' || machine.bootState !== 'ready'
        || !facts || facts.runtimeId !== runtimeId || facts.windowsServices.NTDS !== 'running'
        || !facts.installedRoles.includes('AD-Domain-Services')) {
        return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'Password management requires the active Domain Controller Runtime.' };
      }
      const domain = lab.runtimeState.domains[dc.domainId];
      const replica = domain && Object.values(lab.runtimeState.directoryReplicas).find(item =>
        item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
      if (!domain || !replica) {
        return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The writable Domain Replica does not exist.' };
      }
      if (preparingForest && (domain.kind !== 'forest-root'
        || lab.runtimeState.forests[domain.forestId]?.rootDomainId !== domain.id
        || domain.ridAllocation.ridMasterDcId !== dc.id)) {
        return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Only the first DC can prepare the forest Administrator.' };
      }
      const context = sessionId ? this.getContext(sessionId, labId, callerMachineId, runtimeId) : null;
      if (operation !== 'bootstrap' && (!context || !isDirectoryAuthContextCurrent(lab, context, callerMachineId, runtimeId, this.now()))) {
        return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'A current authenticated Host session is required.' };
      }
      const targetId = operation === 'change' ? context?.principalObjectId : userObjectId;
      const user = targetId !== undefined ? replica.objects[targetId]
        : operation === 'bootstrap' ? Object.values(replica.objects).find(object => object.objectSid === domain.domainSid + '-500') : undefined;
      if (!user || user.lifecycle !== 'live' || !user.objectSid || !user.objectClasses.includes('user') || user.objectClasses.includes('computer')) {
        return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The target User does not exist in this Domain.' };
      }
      if (operation === 'bootstrap') {
        if (user.objectSid !== domain.domainSid + '-500' || (user.credentialRef && !preparingForest)) {
          return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Unauthenticated provisioning is limited to initial Administrator setup.' };
        }
      } else if (operation === 'reset') {
        // Restrict v1 administrative recovery to current Domain Admins
        // membership and the target's effective password-reset permission.
        const principal = context && replica.objects[context.principalObjectId];
        const adminSid = domain.domainSid + '-512';
        if (!context || !principal || !context.tokenSids.includes(adminSid)
          || !buildTokenSids(lab, principal, domain.domainSid, replica.id).includes(adminSid)
          || !checkDirectoryObjectAccess(replica, user, context, DirectoryAccessMask.ControlAccess, DirectoryPasswordRight.Reset).granted) {
          return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Administrative password reset is not authorized.' };
        }
      } else {
        if (!context || user.id !== context.principalObjectId || !user.credentialRef
          || !checkDirectoryObjectAccess(replica, user, context, DirectoryAccessMask.ControlAccess, DirectoryPasswordRight.Change).granted) {
          return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Changing the current account password is not authorized.' };
        }
      }
      return { ok: true, domain, dc, replica, user };
    };

    let previousRef: SecretRef | undefined;
    let secretRef: SecretRef | undefined;
    let kerberosKeyReference: KerberosKeyReference | undefined;
    let kerberosKeyScope: KerberosKeyScope | undefined;
    let initial: PasswordTarget | undefined;
    let passwordPolicy: DomainPasswordPolicy | undefined;
    try {
      const initialLab = await this.repository.getLab(labId);
      const validated = validate(initialLab);
      if (!validated.ok) return validated;
      initial = validated;
      previousRef = initial.user.credentialRef;
      if (preparingForest && previousRef) {
        if (!await this.secretVault.verify(labId, previousRef, password)) {
          return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'The existing forest Administrator credential will not be overwritten.' };
        }
        const latest = validate(await this.repository.getLab(labId));
        if (!latest.ok) return latest;
        if (latest.user.credentialRef?.id !== previousRef.id) {
          return { ok: false, code: 'DIRECTORY_REVISION_CONFLICT', message: 'The credential changed during verification.' };
        }
        return { ok: true, result: { userObjectId: latest.user.id, credentialRef: previousRef } };
      }
      if (operation === 'change' && (!previousRef || typeof oldPassword !== 'string'
        || oldPassword.length > 1024 || !await this.secretVault.verify(labId, previousRef, oldPassword))) {
        return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The current password is incorrect.' };
      }
      passwordPolicy = resolveDomainPasswordPolicy(initialLab, initial.domain, initial.dc.id);
      const policyFailure = validateDomainPassword(password, initial.user, passwordPolicy);
      if (policyFailure) return { ok: false, code: 'PASSWORD_POLICY_VIOLATION', message: policyFailure };
      const lastSetAt = initial.user.passwordLastSetAt
        ?? initial.replica.attributeReplicationMetadata[initial.user.id + ':unicodepwd']?.originatingChangeTime
        ?? 0;
      if (operation === 'change' && passwordPolicy.minimumPasswordAgeDays > 0 && lastSetAt > 0
        && this.now() - lastSetAt < passwordPolicy.minimumPasswordAgeDays * 24 * 60 * 60 * 1000) {
        return { ok: false, code: 'PASSWORD_POLICY_VIOLATION',
          message: 'The domain minimum password age has not elapsed; an administrator reset is required.' };
      }
      if (operation !== 'bootstrap' && passwordPolicy.passwordHistoryCount > 0) {
        const history = [previousRef, ...(initial.user.passwordHistoryRefs || [])]
          .filter((reference): reference is SecretRef => !!reference)
          .slice(0, passwordPolicy.passwordHistoryCount + 1);
        for (const reference of history) {
          if (await this.secretVault.verify(labId, reference, password)) {
            return { ok: false, code: 'PASSWORD_POLICY_VIOLATION',
              message: 'The new password matches one of the passwords retained by the domain password history policy.' };
          }
        }
      }
      secretRef = await this.secretVault.create(labId, 'directory-user-password', password);
      const principalName = stringAttribute(initial.user, 'sAMAccountName') || initial.user.rdnValue;
      kerberosKeyScope = {
        labId,
        domainId: initial.domain.id,
        principalSid: initial.user.objectSid!,
        principalName,
        realm: initial.domain.dnsName,
        kind: 'user'
      };
      kerberosKeyReference = await this.kerberosKeyVault.createPasswordKeySet(
        kerberosKeyScope, password, 4096, secretRef.id
      );
    } catch {
      if (secretRef) await this.secretVault.delete(labId, secretRef).catch(() => {});
      if (kerberosKeyReference && kerberosKeyScope) {
        await this.kerberosKeyVault.deleteKeySet(kerberosKeyScope, kerberosKeyReference).catch(() => {});
      }
      return { ok: false, code: 'SECRET_STORE_FAILED', message: 'The password verifier and Kerberos key material could not be prepared.' };
    }
    if (!secretRef || !kerberosKeyReference || !kerberosKeyScope || !initial || !passwordPolicy) {
      return { ok: false, code: 'SECRET_STORE_FAILED', message: 'The password verifier and Kerberos key material are incomplete.' };
    }

    const nextHistoryRefs = previousRef && operation !== 'bootstrap' && passwordPolicy.passwordHistoryCount > 0
      ? [previousRef, ...(initial.user.passwordHistoryRefs || [])].slice(0, passwordPolicy.passwordHistoryCount)
      : [];
    const retainedHistoryIds = new Set(nextHistoryRefs.map(reference => reference.id));
    const obsoleteHistoryRefs = [...(initial.user.passwordHistoryRefs || []), ...(previousRef ? [previousRef] : [])]
      .filter(reference => !retainedHistoryIds.has(reference.id));

    let result: DirectoryPasswordProvisionResult;
    try {
      result = await this.repository.mutateLab<DirectoryPasswordProvisionResult>(labId, lab => {
        const target = validate(lab);
        if (!target.ok) return { value: target, changed: false };
        const { dc, replica, user } = target;
        if ((preparingForest && user.credentialRef) || user.credentialRef?.id !== previousRef?.id) {
          return { value: { ok: false, code: 'DIRECTORY_REVISION_CONFLICT', message: 'The credential changed before commit.' }, changed: false };
        }
        user.credentialRef = secretRef;
        user.passwordHistoryRefs = nextHistoryRefs.length ? nextHistoryRefs : undefined;
        user.passwordLastSetAt = this.now();
        user.modifiedAt = this.now();
        const nextUsn = Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
          .filter(item => item.domainControllerId === dc.id).map(item => item.highestCommittedUsn)) + 1;
        user.usnChanged = nextUsn;
        replica.revision += 1;
        synchronizeDirectoryUsn(lab, dc.id, { value: nextUsn });
        const metadataKey = user.id + ':unicodepwd';
        const previous = replica.attributeReplicationMetadata[metadataKey] || replica.attributeReplicationMetadata[user.id + ':unicodePwd'];
        delete replica.attributeReplicationMetadata[user.id + ':unicodePwd'];
        replica.attributeReplicationMetadata[metadataKey] = {
          objectId: user.id, attributeName: 'unicodePwd', version: (previous?.version || 0) + 1,
          originatingChangeTime: this.now(), originatingInvocationId: replica.invocationId,
          originatingUsn: nextUsn, localUsn: nextUsn
        };
        lab.runtimeState.directoryRevision += 1;
        lab.metadata.runtimeRevision += 1;
        const event: DirectoryEvent = {
          id: crypto.randomUUID(), labId, partitionId: replica.partitionId, replicaId: replica.id,
          domainControllerId: dc.id, correlationId,
          sequence: ++lab.runtimeState.directoryEventSequence, simulatedAt: this.now(), recordedAt: Date.now(),
          type: operation === 'bootstrap' ? 'directory.authentication.password-provisioned'
            : operation === 'reset' ? 'directory.authentication.password-reset' : 'directory.authentication.password-changed',
          payload: { userObjectId: user.id, secretPurpose: secretRef.purpose, credentialFormat: secretRef.format }
        };
        lab.runtimeState.directoryEvents.push(event);
        return { value: { ok: true, result: { userObjectId: user.id, credentialRef: secretRef } }, changed: true };
      });
    } catch {
      await this.secretVault.delete(labId, secretRef).catch(() => {});
      await this.kerberosKeyVault.deleteKeySet(kerberosKeyScope, kerberosKeyReference).catch(() => {});
      return { ok: false, code: 'DIRECTORY_PERSISTENCE_FAILED', message: 'The credential reference and Kerberos key binding could not be committed.' };
    }
    if (!result.ok) {
      await this.secretVault.delete(labId, secretRef).catch(() => {});
      await this.kerberosKeyVault.deleteKeySet(kerberosKeyScope, kerberosKeyReference).catch(() => {});
      return result;
    }
    for (const [id, context] of this.sessions) {
      if (context.labId === labId && context.principalObjectId === result.result.userObjectId) this.sessions.delete(id);
    }
    for (const obsolete of obsoleteHistoryRefs) {
      await this.secretVault.delete(labId, obsolete).catch(() => {});
    }
    return result;
  }

  async authenticate(labId: string, callerMachineId: string, runtimeId: string, identity: string, password: string, selectedDomainControllerId?: string): Promise<DirectoryAuthenticationResult> {
    if (typeof password !== 'string' || password.length > 1024) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const lab = await this.repository.getLab(labId);
    const machine = lab.runtimeState.machines[callerMachineId];
    const facts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready' || !facts || facts.runtimeId !== runtimeId) {
      return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'The calling Runtime is not active for this Machine.' };
    }
    const resolved = resolveUser(lab, identity, selectedDomainControllerId);
    if (!resolved) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    const { domain, user, dc, replica } = resolved;
    const lockoutPolicy = this.accountLockoutPolicy || resolveDomainAccountLockoutPolicy(lab, domain, dc.id);
    const dcMachine = lab.runtimeState.machines[dc.machineId];
    const dcFacts = lab.runtimeState.machineCapabilities[dc.machineId];
    if (!dcMachine || dcMachine.powerState !== 'running' || dcMachine.bootState !== 'ready'
      || !dcFacts || !dcFacts.runtimeId || !dcFacts.installedRoles.includes('AD-Domain-Services')
      || dcFacts.windowsServices.NTDS !== 'running' || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running') {
      return { ok: false, code: 'DOMAIN_CONTROLLER_UNAVAILABLE', message: 'The selected Domain Controller is not ready to authenticate requests.' };
    }
    if (dc.machineId !== callerMachineId && !selectedDomainControllerId) {
      return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'Remote authentication requires a Host-validated Domain Controller endpoint.' };
    }
    const uac = integerAttribute(user, 'userAccountControl') ?? 512;
    if ((uac & ACCOUNT_DISABLED) !== 0) return { ok: false, code: 'ACCOUNT_DISABLED', message: 'The account is disabled.' };
    if (!user.objectSid || !user.credentialRef || user.credentialRef.purpose !== 'directory-user-password') {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const lockoutState: AccountLockoutState = {
      badPwdCount: integerAttribute(user, 'badPwdCount') ?? 0,
      badPasswordTime: integerAttribute(user, 'badPasswordTime') ?? 0,
      lockoutTime: integerAttribute(user, 'lockoutTime') ?? 0
    };
    const lockout = evaluateAccountLockout(lockoutState, lockoutPolicy, this.now());
    if (lockout.locked) return { ok: false, code: 'ACCOUNT_LOCKED', message: 'The account is locked.' };
    const valid = await this.secretVault.verify(labId, user.credentialRef, password);
    if (!valid) {
      const next = await this.updateAccountLockout(labId, domain.id, dc.id, user.id, state =>
        recordBadPassword(state, lockoutPolicy, this.now()));
      if (next && evaluateAccountLockout(next, lockoutPolicy, this.now()).locked) {
        return { ok: false, code: 'ACCOUNT_LOCKED', message: 'The account is locked.' };
      }
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    if (lockoutState.badPwdCount || lockoutState.badPasswordTime || lockoutState.lockoutTime) {
      await this.updateAccountLockout(labId, domain.id, dc.id, user.id, () => ({
        badPwdCount: 0, badPasswordTime: 0, lockoutTime: 0
      }));
    }
    const sessionId = crypto.randomUUID();
    const issuedAt = this.now();
    const context: DirectoryAuthContext = {
      labId, callerMachineId, runtimeId, domainControllerId: dc.id,
      domainControllerMachineId: dc.machineId, domainControllerRuntimeId: dcFacts.runtimeId, domainId: domain.id,
      principalObjectId: user.id, principalSid: user.objectSid || '',
      tokenSids: buildTokenSids(lab, user, domain.domainSid, replica.id),
      // Password bind: the DC builds the token from current
      // membership; every group in it is enabled.
      denyOnlySids: [],
      authenticationType: 'password', credentialRefId: user.credentialRef.id,
      accountControlVersion: accountControlVersion(replica, user),
      sessionId, issuedAt, expiresAt: issuedAt + this.sessionTtlMs
    };
    // Recheck the account after the asynchronous password verification.
    const current = await this.repository.getLab(labId);
    if (!isDirectoryAuthContextCurrent(current, context, callerMachineId, runtimeId, this.now())) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The account changed during authentication.' };
    }
    const currentPrincipal = current.runtimeState.directoryReplicas[replica.id]?.objects[user.id];
    if (!currentPrincipal) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The account is unavailable.' };
    context.tokenSids = buildTokenSids(current, currentPrincipal, domain.domainSid, replica.id);
    this.sessions.set(sessionId, context);
    const primaryRid = integerAttribute(currentPrincipal, 'primaryGroupID');
    const primaryGroupSid = primaryRid == null ? undefined : domain.domainSid + '-' + primaryRid;
    return { ok: true, session: {
      ...(primaryGroupSid && context.tokenSids.includes(primaryGroupSid) ? { primaryGroupSid } : {}),
      sessionId, principalSid: context.principalSid,
      principalName: stringAttribute(user, 'sAMAccountName') || user.rdnValue,
      domainDnsName: domain.dnsName, tokenSids: [...context.tokenSids], expiresAt: context.expiresAt,
      authenticationType: 'password', domainNetbiosName: domain.netbiosName
    } };
  }

  async authenticateKerberos(
    labId: string, callerMachineId: string, runtimeId: string, principalSid: string,
    /** PAC authorization groups from the verified service ticket,
     *  when the caller verified one (LDAP SASL bind). Their
     *  SE_GROUP_USE_FOR_DENY_ONLY attributes carry into the session;
     *  callers without a PAC (interactive logon lookup) omit it. */
    authorizationGroups?: readonly { sid: string; attributes: number }[]
  ): Promise<DirectoryAuthenticationResult> {
    if (typeof principalSid !== 'string' || !/^S-1-(?:[0-9]+-)*[0-9]+$/i.test(principalSid)) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return { ok: false, code: 'LAB_UNAVAILABLE', message: 'The Lab state could not be read.' }; }
    const machine = lab.runtimeState.machines[callerMachineId];
    const facts = lab.runtimeState.machineCapabilities[callerMachineId];
    const membership = machine?.domainMembership;
    if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready'
      || !facts || facts.runtimeId !== runtimeId) {
      return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'The calling Runtime is not active for this Machine.' };
    }
    const local = localKerberosController(lab, callerMachineId);
    if (local === null) return { ok: false, code: 'DOMAIN_CONTROLLER_UNAVAILABLE', message: 'The local KDC is unavailable.' };
    if (!local && (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
      || !membership.machineTrustRef || membership.machineTrustRef.endpoint !== 'member')) {
      return { ok: false, code: 'DOMAIN_MEMBERSHIP_REQUIRED', message: 'A joined Machine with an established Secure Channel is required.' };
    }
    const domain = lab.runtimeState.domains[local?.domainId ?? membership?.domainId ?? ''];
    const dc = local ?? lab.runtimeState.domainControllers[membership?.domainControllerId ?? ''];
    const dcMachine = dc && lab.runtimeState.machines[dc.machineId];
    const dcFacts = dc && lab.runtimeState.machineCapabilities[dc.machineId];
    if (!domain || !dc || dc.domainId !== domain.id || dc.promotionState !== 'active'
      || dc.ntdsServiceState !== 'running' || !dcMachine || dcMachine.powerState !== 'running'
      || dcMachine.bootState !== 'ready' || !dcFacts || !dcFacts.runtimeId
      || !dcFacts.installedRoles.includes('AD-Domain-Services')
      || dcFacts.windowsServices.NTDS !== 'running' || dcFacts.windowsServices.Kdc !== 'running') {
      return { ok: false, code: 'DOMAIN_CONTROLLER_UNAVAILABLE', message: 'The selected Domain Controller is not ready to authenticate requests.' };
    }
    const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(item =>
      item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
    if (replicas.length !== 1) return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The writable Domain naming context is unavailable.' };
    const replica = replicas[0];
    if (!local && membership?.machineTrustRef) {
      const computer = replica.objects[membership.computerObjectId];
      const memberRef = membership.machineTrustRef;
      const dcRef = computer?.machineTrustRef;
      if (!computer || computer.lifecycle !== 'live' || !computer.objectClasses.includes('computer')
        || !computer.objectSid || !dcRef || dcRef.endpoint !== 'dc'
        || dcRef.pairId !== memberRef.pairId || dcRef.generation !== memberRef.generation
        || dcRef.id === memberRef.id || dcRef.format !== 'utf16le-machine-password'
        || memberRef.format !== 'utf16le-machine-password') {
        return { ok: false, code: 'DOMAIN_SECURE_CHANNEL_INVALID', message: 'The joined Machine no longer has a current paired Secure Channel.' };
      }
    }
    const users = Object.values(replica.objects).filter(object => object.lifecycle === 'live'
      && object.objectClasses.includes('user') && !object.objectClasses.includes('computer')
      && object.objectSid?.toUpperCase() === principalSid.toUpperCase());
    if (users.length !== 1) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    const user = users[0];
    if ((integerAttribute(user, 'userAccountControl') ?? 512) & ACCOUNT_DISABLED) {
      return { ok: false, code: 'ACCOUNT_DISABLED', message: 'The account is disabled.' };
    }
    if (!user.credentialRef || user.credentialRef.purpose !== 'directory-user-password') {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const lockoutPolicy = this.accountLockoutPolicy || resolveDomainAccountLockoutPolicy(lab, domain, dc.id);
    const lockoutState: AccountLockoutState = {
      badPwdCount: integerAttribute(user, 'badPwdCount') ?? 0,
      badPasswordTime: integerAttribute(user, 'badPasswordTime') ?? 0,
      lockoutTime: integerAttribute(user, 'lockoutTime') ?? 0
    };
    if (evaluateAccountLockout(lockoutState, lockoutPolicy, this.now()).locked) {
      return { ok: false, code: 'ACCOUNT_LOCKED', message: 'The account is locked.' };
    }
    const sessionId = crypto.randomUUID();
    const issuedAt = this.now();
    const context: DirectoryAuthContext = {
      labId, callerMachineId, runtimeId, domainControllerId: dc.id,
      domainControllerMachineId: dc.machineId, domainControllerRuntimeId: dcFacts.runtimeId, domainId: domain.id,
      principalObjectId: user.id, principalSid: user.objectSid || '',
      tokenSids: buildTokenSids(lab, user, domain.domainSid, replica.id),
      denyOnlySids: denyOnlySidsFromGroups(authorizationGroups),
      authenticationType: 'kerberos', credentialRefId: user.credentialRef.id,
      accountControlVersion: accountControlVersion(replica, user),
      sessionId, issuedAt, expiresAt: issuedAt + this.sessionTtlMs
    };
    const current = await this.repository.getLab(labId);
    if (!isDirectoryAuthContextCurrent(current, context, callerMachineId, runtimeId, this.now())) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The account or Machine membership changed during authentication.' };
    }
    const currentPrincipal = current.runtimeState.directoryReplicas[replica.id]?.objects[user.id];
    if (!currentPrincipal) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The account is unavailable.' };
    context.tokenSids = buildTokenSids(current, currentPrincipal, domain.domainSid, replica.id);
    this.sessions.set(sessionId, context);
    const primaryRid = integerAttribute(currentPrincipal, 'primaryGroupID');
    const primaryGroupSid = primaryRid == null ? undefined : domain.domainSid + '-' + primaryRid;
    return { ok: true, session: {
      ...(primaryGroupSid && context.tokenSids.includes(primaryGroupSid) ? { primaryGroupSid } : {}),
      sessionId, principalSid: context.principalSid,
      principalName: stringAttribute(currentPrincipal, 'sAMAccountName') || currentPrincipal.rdnValue,
      domainDnsName: domain.dnsName, domainNetbiosName: domain.netbiosName,
      tokenSids: [...context.tokenSids], expiresAt: context.expiresAt, authenticationType: 'kerberos'
    } };
  }

  async unlockAccount(
    labId: string, callerMachineId: string, runtimeId: string, sessionId: string,
    userObjectId: string, expectedRevision: number
  ): Promise<{ ok: true; result: { userObjectId: string } } | DirectoryAuthenticationFailure> {
    const lab = await this.repository.getLab(labId);
    if (lab.runtimeState.directoryRevision !== expectedRevision) {
      return { ok: false, code: 'DIRECTORY_REVISION_CONFLICT', message: 'The Directory changed since the caller loaded it.' };
    }
    const context = this.getContext(sessionId, labId, callerMachineId, runtimeId);
    if (!context || !isDirectoryAuthContextCurrent(lab, context, callerMachineId, runtimeId, this.now())) {
      return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'A current authenticated Domain Admin session is required.' };
    }
    const domain = lab.runtimeState.domains[context.domainId];
    const replica = domain && Object.values(lab.runtimeState.directoryReplicas).find(item =>
      item.domainControllerId === context.domainControllerId
        && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
    const principal = replica?.objects[context.principalObjectId];
    const target = replica?.objects[userObjectId];
    const adminSid = domain?.domainSid + '-512';
    if (!domain || !replica || !principal || !target || target.lifecycle !== 'live'
      || !target.objectClasses.includes('user') || target.objectClasses.includes('computer')
      || !adminSid || !context.tokenSids.includes(adminSid)
      || !buildTokenSids(lab, principal, domain.domainSid, replica.id).includes(adminSid)) {
      return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Unlocking a Domain account requires current Domain Admins membership.' };
    }
    const state = await this.updateAccountLockout(labId, domain.id, context.domainControllerId, target.id, () => ({
      badPwdCount: 0, badPasswordTime: 0, lockoutTime: 0
    }));
    if (!state) return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The target Domain account is unavailable.' };
    return { ok: true, result: { userObjectId } };
  }

  async getDomainPasswordPolicy(
    sessionId: string, labId: string, machineId: string, runtimeId: string
  ): Promise<{ ok: true; result: DomainPasswordPolicy } | DirectoryAuthenticationFailure> {
    const context = await this.getValidatedContext(sessionId, labId, machineId, runtimeId);
    if (!context) return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'A current authenticated Domain session is required.' };
    const lab = await this.repository.getLab(labId);
    const domain = lab.runtimeState.domains[context.domainId];
    if (!domain) return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The authenticated Domain is unavailable.' };
    return { ok: true, result: resolveDomainPasswordPolicy(lab, domain, context.domainControllerId) };
  }

  async getAccountLockoutPolicy(
    sessionId: string, labId: string, machineId: string, runtimeId: string
  ): Promise<{ ok: true; result: AccountLockoutPolicy } | DirectoryAuthenticationFailure> {
    const context = await this.getValidatedContext(sessionId, labId, machineId, runtimeId);
    if (!context) return { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'A current authenticated Domain session is required.' };
    const lab = await this.repository.getLab(labId);
    const domain = lab.runtimeState.domains[context.domainId];
    if (!domain) return { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The authenticated Domain is unavailable.' };
    return { ok: true, result: this.accountLockoutPolicy || resolveDomainAccountLockoutPolicy(
      lab, domain, context.domainControllerId
    ) };
  }

  getContext(sessionId: string, labId: string, machineId: string, runtimeId: string): DirectoryAuthContext | null {
    const context = this.sessions.get(sessionId);
    if (!context || context.labId !== labId || context.callerMachineId !== machineId || context.runtimeId !== runtimeId) return null;
    if (context.expiresAt <= this.now()) { this.sessions.delete(sessionId); return null; }
    return structuredClone(context);
  }

  async getValidatedContext(sessionId: string, labId: string, machineId: string, runtimeId: string): Promise<DirectoryAuthContext | null> {
    const context = this.getContext(sessionId, labId, machineId, runtimeId);
    if (!context) return null;
    try {
      const lab = await this.repository.getLab(labId);
      if (this.sessions.has(sessionId) && isDirectoryAuthContextCurrent(lab, context, machineId, runtimeId, this.now())) return context;
    } catch { /* A failed persistent-state check must not authorize access. */ }
    this.sessions.delete(sessionId);
    return null;
  }

  revoke(sessionId: string, labId: string, machineId: string, runtimeId: string): boolean {
    const context = this.sessions.get(sessionId);
    if (!context || context.labId !== labId || context.callerMachineId !== machineId || context.runtimeId !== runtimeId) return false;
    return this.sessions.delete(sessionId);
  }

  revokeRuntime(labId: string, machineId: string, runtimeId: string): void {
    for (const [id, context] of this.sessions) {
      if (context.labId === labId && context.callerMachineId === machineId && context.runtimeId === runtimeId) this.sessions.delete(id);
    }
  }
}
