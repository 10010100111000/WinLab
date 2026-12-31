import type { LocalSamUserRecord } from '../../types';
import type { MachineKernel } from '../machine/MachineKernel';

export interface LocalAccountPolicy {
  minLength: number;
  complexity: boolean;
  maxAgeDays: number;
  minAgeDays: number;
  history: number;
  lockoutThreshold: number;
  lockoutMinutes: number;
  lockoutWindowMinutes: number;
}

export interface SamEnvironment {
  now(machineId: string): number;
  policy(machineId: string): Partial<LocalAccountPolicy>;
  /** Machine whose SAM hive container holds the account database. */
  machine?(machineId: string): MachineKernel | undefined;
}

export const defaultPolicy: LocalAccountPolicy = {
  minLength: 0, complexity: true, maxAgeDays: 42, minAgeDays: 0, history: 0,
  lockoutThreshold: 0, lockoutMinutes: 10, lockoutWindowMinutes: 10
};

export function meetsPasswordPolicy(password: string, name: string, fullName: string | undefined,
  policy: LocalAccountPolicy): boolean {
  if (password.length < policy.minLength) return false;
  if (!policy.complexity) return true;
  const folded = password.toLowerCase();
  const parts = [name, ...(fullName ?? '').split(/[,._\s#-]+/)];
  if (parts.some(part => part.length >= 3 && folded.includes(part.toLowerCase()))) return false;
  const categories = [/\p{Lu}/u, /\p{Ll}/u, /\p{Nd}/u, /[^\p{L}\p{N}]/u, /[\p{Lo}\p{Lm}]/u];
  return password.length >= 6 && categories.filter(category => category.test(password)).length >= 3;
}

const minute = 60_000;
const day = 1440 * minute;

export function locked(user: LocalSamUserRecord, policy: LocalAccountPolicy, now: number): boolean {
  return user.lockedAt !== undefined &&
    (policy.lockoutMinutes === 0 || now < user.lockedAt + policy.lockoutMinutes * minute);
}

export function clearFailures(user: LocalSamUserRecord): void {
  delete user.lockedAt;
  delete user.badPasswordCount;
  delete user.lastBadPasswordAt;
}

export function recordFailure(user: LocalSamUserRecord, policy: LocalAccountPolicy, now: number): void {
  if (user.lockedAt !== undefined || user.lastBadPasswordAt === undefined ||
      now - user.lastBadPasswordAt >= policy.lockoutWindowMinutes * minute) clearFailures(user);
  user.badPasswordCount = (user.badPasswordCount ?? 0) + 1;
  user.lastBadPasswordAt = now;
  if (policy.lockoutThreshold > 0 && user.badPasswordCount >= policy.lockoutThreshold) user.lockedAt = now;
}

export function passwordDates(user: LocalSamUserRecord, policy: LocalAccountPolicy) {
  const set = user.passwordLastSet ? Date.parse(user.passwordLastSet) : NaN;
  if (!Number.isFinite(set)) return { expires: null, changeable: null };
  return {
    expires: user.passwordNeverExpires || policy.maxAgeDays <= 0 ? null : set + policy.maxAgeDays * day,
    changeable: user.cannotChange ? null : set + (user.mustChange ? 0 : policy.minAgeDays * day)
  };
}

export function expired(user: LocalSamUserRecord, policy: LocalAccountPolicy, now: number): boolean {
  const { expires } = passwordDates(user, policy);
  return expires !== null && now >= expires;
}

export function tooYoung(user: LocalSamUserRecord, policy: LocalAccountPolicy, now: number): boolean {
  const { changeable } = passwordDates(user, policy);
  return changeable !== null && now < changeable;
}
