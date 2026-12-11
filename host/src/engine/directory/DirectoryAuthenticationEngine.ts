import type { DirectoryEvent, DirectoryObjectRecord, LabRecord, SecretRef } from '../../types';
import { SecretVault } from '../../storage/SecretVault';
import type { LabRepository } from '../../storage/LabRepository';

export interface DirectoryAuthContext {
  labId: string;
  callerMachineId: string;
  runtimeId: string;
  domainControllerId: string;
  domainId: string;
  principalObjectId: string;
  principalSid: string;
  tokenSids: string[];
  authenticationType: 'password';
  sessionId: string;
  issuedAt: number;
  expiresAt: number;
}

export interface DirectoryAuthSession {
  sessionId: string;
  principalSid: string;
  principalName: string;
  domainDnsName: string;
  expiresAt: number;
}

export type DirectoryAuthenticationFailure = { ok: false; code: string; message: string };
export type DirectoryAuthenticationResult = { ok: true; session: DirectoryAuthSession } | DirectoryAuthenticationFailure;
export type DirectoryPasswordProvisionResult =
  | { ok: true; result: { userObjectId: string; credentialRef: SecretRef } }
  | DirectoryAuthenticationFailure;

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

function resolveUser(lab: LabRecord, identity: string) {
  const normalized = identity.trim().toLowerCase();
  if (!normalized) return null;
  for (const domain of Object.values(lab.runtimeState.domains)) {
    const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
      item.partitionId === domain.namingContextPartitionId && item.mode === 'writable'
    );
    if (!replica) continue;
    const user = Object.values(replica.objects).find(object => {
      if (object.lifecycle !== 'live' || !object.objectClasses.includes('user') || object.objectClasses.includes('computer')) return false;
      return [stringAttribute(object, 'sAMAccountName'), stringAttribute(object, 'userPrincipalName'), object.distinguishedName]
        .some(value => value?.toLowerCase() === normalized);
    });
    if (!user) continue;
    const dc = Object.values(lab.runtimeState.domainControllers).find(item =>
      item.domainId === domain.id && item.promotionState === 'active' && item.ntdsServiceState === 'running'
    );
    if (!dc) return null;
    return { domain, replica, user, dc };
  }
  return null;
}

function buildTokenSids(lab: LabRecord, user: DirectoryObjectRecord, domainSid: string): string[] {
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[user.id]);
  if (!replica) return [];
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

export class DirectoryAuthenticationEngine {
  private readonly sessions = new Map<string, DirectoryAuthContext>();
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault,
    private readonly now: () => number = () => Date.now(),
    private readonly sessionTtlMs: number = DEFAULT_SESSION_TTL
  ) {}

  async setPassword(
    labId: string, callerMachineId: string, runtimeId: string,
    userObjectId: string | undefined, password: string, expectedRevision: number,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryPasswordProvisionResult> {
    let secretRef: SecretRef;
    try {
      secretRef = await this.secretVault.create(labId, 'directory-user-password', password);
    } catch (cause) {
      return { ok: false, code: 'SECRET_STORE_FAILED', message: cause instanceof Error ? cause.message : 'The password verifier could not be stored.' };
    }
    try {
      const result = await this.repository.mutateLab<DirectoryPasswordProvisionResult>(labId, lab => {
        if (lab.runtimeState.directoryRevision !== expectedRevision) {
          return { value: { ok: false, code: 'DIRECTORY_REVISION_CONFLICT', message: 'The Directory changed since the caller loaded it.' }, changed: false };
        }
        const dc = Object.values(lab.runtimeState.domainControllers).find(item =>
          item.machineId === callerMachineId && item.promotionState === 'active' && item.ntdsServiceState === 'running'
        );
        const machine = lab.runtimeState.machines[callerMachineId];
        const facts = lab.runtimeState.machineCapabilities[callerMachineId];
        if (!dc || machine?.powerState !== 'running' || machine.bootState !== 'ready'
          || !facts || facts.runtimeId !== runtimeId || facts.windowsServices.NTDS !== 'running'
          || !facts.installedRoles.includes('AD-Domain-Services')) {
          return { value: { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'Password provisioning requires the active Domain Controller Runtime.' }, changed: false };
        }
        const domain = lab.runtimeState.domains[dc.domainId];
        const replica = domain && Object.values(lab.runtimeState.directoryReplicas).find(item =>
          item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable'
        );
        const user = userObjectId !== undefined
          ? replica?.objects[userObjectId]
          : domain && replica && Object.values(replica.objects).find(object => object.objectSid === domain.domainSid + '-500');
        if (!domain || !replica || !user || user.lifecycle !== 'live' || !user.objectClasses.includes('user') || user.objectClasses.includes('computer')) {
          return { value: { ok: false, code: 'DIRECTORY_NOT_FOUND', message: 'The target User does not exist in this Domain.' }, changed: false };
        }
        if (user.objectSid !== domain.domainSid + '-500' || user.credentialRef) {
          return { value: { ok: false, code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Unauthenticated password provisioning is limited to the one-time initial Administrator credential setup.' }, changed: false };
        }
        user.credentialRef = secretRef;
        user.modifiedAt = this.now();
        const nextUsn = Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
          .filter(item => item.domainControllerId === dc.id).map(item => item.highestCommittedUsn)) + 1;
        user.usnChanged = nextUsn;
        replica.highestCommittedUsn = nextUsn;
        replica.revision += 1;
        const metadataKey = user.id + ':unicodePwd';
        const previous = replica.attributeReplicationMetadata[metadataKey];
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
          type: 'directory.authentication.password-provisioned',
          payload: { userObjectId: user.id, secretPurpose: secretRef.purpose, credentialFormat: secretRef.format }
        };
        lab.runtimeState.directoryEvents.push(event);
        return { value: { ok: true, result: { userObjectId: user.id, credentialRef: secretRef } }, changed: true };
      });
      if (!result.ok) await this.secretVault.delete(labId, secretRef);
      return result;
    } catch (cause) {
      await this.secretVault.delete(labId, secretRef);
      return { ok: false, code: 'DIRECTORY_PERSISTENCE_FAILED', message: cause instanceof Error ? cause.message : 'The credential reference could not be committed.' };
    }
  }

  async authenticate(labId: string, callerMachineId: string, runtimeId: string, identity: string, password: string): Promise<DirectoryAuthenticationResult> {
    const lab = await this.repository.getLab(labId);
    const machine = lab.runtimeState.machines[callerMachineId];
    const facts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready' || !facts || facts.runtimeId !== runtimeId) {
      return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'The calling Runtime is not active for this Machine.' };
    }
    const resolved = resolveUser(lab, identity);
    if (!resolved) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    const { domain, user, dc } = resolved;
    if (dc.machineId !== callerMachineId) {
      return { ok: false, code: 'RUNTIME_NOT_AUTHORIZED', message: 'Directory Authentication v1 accepts logons only through the active Domain Controller Runtime.' };
    }
    const uac = integerAttribute(user, 'userAccountControl') ?? 512;
    if ((uac & ACCOUNT_DISABLED) !== 0) return { ok: false, code: 'ACCOUNT_DISABLED', message: 'The account is disabled.' };
    if (!user.credentialRef || user.credentialRef.purpose !== 'directory-user-password') {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    }
    const valid = await this.secretVault.verify(labId, user.credentialRef, password);
    if (!valid) return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The user name or password is incorrect.' };
    const sessionId = crypto.randomUUID();
    const issuedAt = this.now();
    const context: DirectoryAuthContext = {
      labId, callerMachineId, runtimeId, domainControllerId: dc.id, domainId: domain.id,
      principalObjectId: user.id, principalSid: user.objectSid || '',
      tokenSids: buildTokenSids(lab, user, domain.domainSid),
      authenticationType: 'password', sessionId, issuedAt, expiresAt: issuedAt + this.sessionTtlMs
    };
    this.sessions.set(sessionId, context);
    return { ok: true, session: {
      sessionId, principalSid: context.principalSid,
      principalName: stringAttribute(user, 'sAMAccountName') || user.rdnValue,
      domainDnsName: domain.dnsName, expiresAt: context.expiresAt
    } };
  }

  getContext(sessionId: string, labId: string, machineId: string, runtimeId: string): DirectoryAuthContext | null {
    const context = this.sessions.get(sessionId);
    if (!context || context.labId !== labId || context.callerMachineId !== machineId || context.runtimeId !== runtimeId) return null;
    if (context.expiresAt <= this.now()) { this.sessions.delete(sessionId); return null; }
    return structuredClone(context);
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
