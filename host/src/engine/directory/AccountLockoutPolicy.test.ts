import { describe, expect, it } from 'vitest';
import {
  DEFAULT_ACCOUNT_LOCKOUT_POLICY,
  evaluateAccountLockout,
  recordBadPassword
} from './AccountLockoutPolicy';

describe('domain account lockout policy', () => {
  const policy = { ...DEFAULT_ACCOUNT_LOCKOUT_POLICY, threshold: 5 };
  const now = 1_800_000_000_000;

  it('counts failures only within the observation window', () => {
    expect(evaluateAccountLockout({
      badPwdCount: 4, badPasswordTime: now - policy.observationWindowMs - 1, lockoutTime: 0
    }, policy, now).badPwdCount).toBe(0);
  });

  it('locks an account when the configured threshold is reached', () => {
    const next = recordBadPassword({
      badPwdCount: 4, badPasswordTime: now - 1000, lockoutTime: 0
    }, policy, now);
    expect(next).toEqual({ badPwdCount: 5, badPasswordTime: now, lockoutTime: now });
    expect(evaluateAccountLockout(next, policy, now).locked).toBe(true);
  });

  it('keeps an account locked until the lockout duration elapses', () => {
    const state = { badPwdCount: 5, badPasswordTime: now, lockoutTime: now };
    expect(evaluateAccountLockout(state, policy, now + policy.durationMs - 1).locked).toBe(true);
    expect(evaluateAccountLockout(state, policy, now + policy.durationMs).locked).toBe(false);
    expect(evaluateAccountLockout(state, policy, now + policy.durationMs).badPwdCount).toBe(0);
  });

  it('supports indefinite lockout when duration is zero', () => {
    const state = { badPwdCount: 5, badPasswordTime: now, lockoutTime: now };
    expect(evaluateAccountLockout(state, { ...policy, durationMs: 0 }, now + 365 * 86400000).locked).toBe(true);
  });

  it('allows administrators to disable lockout by setting threshold to zero', () => {
    const next = recordBadPassword({ badPwdCount: 99, badPasswordTime: now, lockoutTime: 0 },
      { ...policy, threshold: 0 }, now);
    expect(next.lockoutTime).toBe(0);
  });
});
