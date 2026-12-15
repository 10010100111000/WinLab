export interface AccountLockoutPolicy {
  /** Number of consecutive bad passwords before an account is locked. Zero disables lockout. */
  threshold: number;
  /** Duration of a lockout in milliseconds. Zero means an administrator must unlock it. */
  durationMs: number;
  /** Window in which failed attempts are counted, in milliseconds. */
  observationWindowMs: number;
}

export interface AccountLockoutState {
  badPwdCount: number;
  badPasswordTime: number;
  lockoutTime: number;
}

export interface AccountLockoutEvaluation {
  locked: boolean;
  expired: boolean;
  badPwdCount: number;
  lockoutTime: number;
}

// Matches the Default Domain Policy catalog defaults. A zero threshold means
// that accounts are not locked out until an administrator configures a policy.
export const DEFAULT_ACCOUNT_LOCKOUT_POLICY: Readonly<AccountLockoutPolicy> = Object.freeze({
  threshold: 0,
  durationMs: 10 * 60 * 1000,
  observationWindowMs: 10 * 60 * 1000
});

/**
 * Evaluate the lab's simplified account-lockout state.
 * Timestamps are Unix milliseconds in this teaching runtime; they are not
 * serialized as native Windows FILETIME values.
 */
export function evaluateAccountLockout(
  state: AccountLockoutState,
  policy: AccountLockoutPolicy,
  now: number
): AccountLockoutEvaluation {
  const validCount = Number.isSafeInteger(state.badPwdCount) && state.badPwdCount > 0
    ? state.badPwdCount : 0;
  const lastFailure = Number.isFinite(state.badPasswordTime) ? state.badPasswordTime : 0;
  const lockoutTime = Number.isFinite(state.lockoutTime) ? state.lockoutTime : 0;
  if (lockoutTime > 0) {
    const expired = policy.durationMs > 0 && now - lockoutTime >= policy.durationMs;
    return { locked: !expired, expired, badPwdCount: expired ? 0 : validCount,
      lockoutTime: expired ? 0 : lockoutTime };
  }
  const inWindow = lastFailure > 0 && now >= lastFailure
    && now - lastFailure <= policy.observationWindowMs;
  return { locked: false, expired: false,
    badPwdCount: inWindow ? validCount : 0, lockoutTime: 0 };
}

export function recordBadPassword(
  state: AccountLockoutState,
  policy: AccountLockoutPolicy,
  now: number
): AccountLockoutState {
  const current = evaluateAccountLockout(state, policy, now);
  const count = current.badPwdCount + 1;
  return {
    badPwdCount: count,
    badPasswordTime: now,
    lockoutTime: policy.threshold > 0 && count >= policy.threshold ? now : current.lockoutTime
  };
}
