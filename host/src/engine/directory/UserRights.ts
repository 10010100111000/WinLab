export interface UserRightPolicy {
  allow?: string[];
  deny?: string[];
}
export interface UserRightDecision {
  allowed: boolean;
  reason: 'denied' | 'not-allowed' | 'allowed' | 'not-configured';
}
function normalizeSid(value: string): string {
  return String(value || '').trim().replace(/^[*]/, '').toUpperCase();
}
export function parseUserRightSidList(value: string): string[] {
  if (typeof value !== 'string' || !value.trim()) return [];
  return [...new Set(value.split(',').map(normalizeSid).filter(Boolean))];
}
/**
 * Evaluate a single Windows logon right against the authenticated PAC token.
 * Deny rights take precedence. An absent allow right is Not Configured and
 * does not impose a new restriction on the existing OS default.
 */
export function evaluateUserRight(policy: UserRightPolicy, tokenSids: string[]): UserRightDecision {
  const token = new Set(tokenSids.map(normalizeSid).filter(Boolean));
  const denied = (policy.deny || []).map(normalizeSid);
  if (denied.some(sid => token.has(sid))) return { allowed: false, reason: 'denied' };
  if (policy.allow !== undefined) {
    const allowed = policy.allow.map(normalizeSid);
    if (!allowed.some(sid => token.has(sid))) return { allowed: false, reason: 'not-allowed' };
    return { allowed: true, reason: 'allowed' };
  }
  return { allowed: true, reason: 'not-configured' };
}
