import { expect, it } from 'vitest';
import { InteractiveLogonPolicy, interactiveGroups } from './InteractiveLogonPolicy';

const sid = 'S-1-5-21-1-2-3-1001';
const domainGroup = 'S-1-5-21-1-2-3-512';
const administrators = 'S-1-5-32-544';

it('uses directory aliases only on the controller and expands member aliases from local records', () => {
  const source = [domainGroup, administrators];
  const policy = new InteractiveLogonPolicy();
  const controller = interactiveGroups(sid, source, null);
  expect(policy.evaluate('dc', controller, true)).toMatchObject({ ok: true, isAdmin: true });
  const member = interactiveGroups(sid, source, []);
  expect(member).not.toContain(administrators);
  expect(policy.evaluate('ws', member)).toMatchObject({ ok: false });
  const assigned = interactiveGroups(sid, source, [{
    id: 'admins', name: 'Administrators', sid: administrators, builtIn: true, members: [domainGroup]
  }]);
  expect(policy.evaluate('ws', assigned)).toMatchObject({ ok: true, isAdmin: true });
});

it('does not infer local administrator membership from a RID or domain group name', () => {
  const policy = new InteractiveLogonPolicy(() => ({ SeInteractiveLogonRight: ['*S-1-5-4'] }));
  expect(policy.evaluate('ws', interactiveGroups('S-1-5-21-1-2-3-500', [domainGroup], [])))
    .toEqual({ ok: true, isAdmin: false });
});
