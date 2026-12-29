import { describe, expect, it } from 'vitest';
import { evaluateUserRight, parseUserRightSidList } from './UserRights';

describe('User Rights Assignment evaluation', () => {
  it('parses GptTmpl SID lists and removes the INF marker', () => {
    expect(parseUserRightSidList('*S-1-5-32-544,*S-1-5-11,S-1-5-11'))
      .toEqual(['S-1-5-32-544', 'S-1-5-11']);
  });
  it('applies deny before allow', () => {
    expect(evaluateUserRight({
      allow: ['S-1-5-11', 'S-1-5-32-544'],
      deny: ['S-1-5-32-544']
    }, ['S-1-5-32-544', 'S-1-5-11'])).toEqual({ allowed: false, reason: 'denied' });
  });
  it('requires a token SID to match a configured allow list', () => {
    expect(evaluateUserRight({ allow: ['S-1-5-32-544'] }, ['S-1-5-11']))
      .toEqual({ allowed: false, reason: 'not-allowed' });
  });
  it('does not add restrictions when the allow right is not configured', () => {
    expect(evaluateUserRight({ deny: ['S-1-5-32-546'] }, ['S-1-5-11']))
      .toEqual({ allowed: true, reason: 'not-configured' });
  });
  it('matches SIDs case-insensitively', () => {
    expect(evaluateUserRight({ allow: ['s-1-5-11'] }, ['S-1-5-11']).allowed).toBe(true);
  });
});
