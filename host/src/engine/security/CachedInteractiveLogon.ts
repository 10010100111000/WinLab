import type { MachineKernel } from '../machine/MachineKernel';
import type { LabRecord } from '../../types';
import type { LsassSessionEngine } from './LsassSessionEngine';
import { interactiveGroups } from './InteractiveLogonPolicy';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { loadSamFromHive } from '../sam/SamHive';

interface CachedAccount {
  domainDnsName: string;
  principalName: string;
  principalSid: string;
  tokenSids: string[];
  loginNames: string[];
  salt: string;
  verifier: string;
  iterations: number;
  lastUsed: number;
}

const invalid = { ok: false, error: { code: 'CACHED_LOGON_UNAVAILABLE',
  message: 'No valid cached domain credentials are available.', retryable: false } } as const;
const decode = (value: string) => Uint8Array.from(atob(value), ch => ch.charCodeAt(0));

// Verify the simulator's existing offline record. The desktop supplies
// credentials only. Account identity and memberships come from this machine.
export async function cachedInteractiveLogon(machine: MachineKernel, lab: LabRecord,
  lsass: LsassSessionEngine, args: Record<string, unknown>) {
  const { username, password, resumeLogonId } = args;
  if (typeof username !== 'string' || typeof password !== 'string' || !password ||
      (resumeLogonId !== undefined && typeof resumeLogonId !== 'string')) return invalid;
  const state = lab.runtimeState;
  const runtime = state.machines[machine.id];
  const membership = runtime?.domainMembership;
  // Alias groups come from the SAM hive container (the authority), not the
  // read-time localSam projection on the lab record.
  const sam = loadSamFromHive(ensureRegistryState(machine).sam);
  if (!sam || membership?.phase !== 'joined' || Object.values(state.domainControllers)
    .some(dc => dc.machineId === machine.id && dc.promotionState === 'active')) return invalid;
  const domain = state.domains[membership.domainId]?.dnsName.toLowerCase();
  if (!domain || machine.identity.domain?.toLowerCase() !== domain) return invalid;
  const cache = machine.getExtensionState<CachedAccount[]>('os.domainLogonCache') ?? [];
  const name = username.toLowerCase();
  const aliases = new Set([name]);
  if (name.endsWith('@' + domain)) aliases.add(name.slice(0, -domain.length - 1));
  const record = cache.find(item => item.domainDnsName === domain &&
    (aliases.has(item.principalName) || item.loginNames?.some(alias => aliases.has(alias))));
  if (!record || record.iterations !== 120000) return invalid;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const actual = new Uint8Array(await crypto.subtle.deriveBits({
    name: 'PBKDF2', hash: 'SHA-256', salt: decode(record.salt), iterations: record.iterations
  }, key, 256));
  const expected = decode(record.verifier);
  if (actual.length !== expected.length) return invalid;
  let difference = 0;
  for (let i = 0; i < actual.length; ++i) difference |= actual[i] ^ expected[i];
  if (difference !== 0) return invalid;
  const labId = lab.metadata.id;
  const locked = resumeLogonId ? lsass.getCurrentInteractiveSession(labId, machine.id) : null;
  if (resumeLogonId && (!locked || locked.logonId !== resumeLogonId || locked.principalSid !== record.principalSid)) return invalid;
  const tokenSids = interactiveGroups(record.principalSid, record.tokenSids, Object.values(sam.groups));
  const decision = lsass.interactivePolicy.evaluate(machine.id, tokenSids);
  if (!decision.ok) return { ok: false, error: { code: decision.code, message: decision.message, retryable: false } };
  const session = locked ?? lsass.registerLogonSession({
    labId, machineId: machine.id, machineName: machine.identity.computerName, username: record.principalName,
    domain, principalSid: record.principalSid, logonType: 'CachedInteractive',
    authPackage: 'Negotiate', logonServer: machine.identity.computerName, isAdmin: decision.isAdmin
  });
  return { ok: true, result: { principalSid: record.principalSid, principalName: record.principalName,
    domain, tokenSids, logonId: session.logonId } };
}
