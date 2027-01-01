/* Local account tools share the machine SAM used by interactive logon. */
(function () {
  'use strict';
  const WS = window.WS;
  const lower = value => String(value).toLowerCase();
  const logonPrincipals = {
    'S-1-5-4': 'NT AUTHORITY\\INTERACTIVE',
    'S-1-5-11': 'NT AUTHORITY\\Authenticated Users',
    'S-1-5-18': 'NT AUTHORITY\\SYSTEM',
    'S-1-5-19': 'NT AUTHORITY\\LOCAL SERVICE',
    'S-1-5-20': 'NT AUTHORITY\\NETWORK SERVICE'
  };
  let view = { users: [], groups: [] };
  let pending = Promise.resolve();

  /* Labs 01/02/20: operation audit + real SAM snapshot published as
   * lab.sam for the checker. Entries record the caller
   * identity/elevation and the target account's SID/enabled state at
   * the time — never passwords or credential material. Lab 01 uses it
   * to prove a disable really happened before re-enable; Lab 02 uses
   * rename/delete/create entries to bind the account SID across the
   * rename and delete+recreate sequence (a snapshot alone cannot). */
  const samAudit = [];
  const isSamLab = () => !!(WS.context
    && ['windows-sam', 'windows-users-groups', 'windows-sid',
      'windows-token', 'windows-privileges'].includes(WS.context.labId));
  function callerFacts() {
    const id = (WS.fs && WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session || {};
    const token = WS.sec.accessToken(id);
    return {
      principalName: id.principalName || id.user || null,
      principalSid: token?.principalSid || null,
      isElevated: !!token?.isElevated
    };
  }
  function publishSamLab() {
    if (!isSamLab()) return;
    try {
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.sam', {
        audit: samAudit.slice(-400),
        users: view.users.map(u => ({
          name: u.name, sid: u.sid, enabled: !!u.enabled,
          fullName: u.fullName || '', description: u.description || '',
          passwordLastSet: u.passwordLastSet || null,
          lastLogon: u.lastLogon || null, hasPassword: !!u.hasPassword
        })),
        groups: view.groups.map(g => ({
          name: g.name, sid: g.sid, memberSids: [...(g.memberSids || [])]
        }))
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function note(action, detail, ok, extra) {
    if (!isSamLab()) return;
    samAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...callerFacts(), ...(extra || {}) });
    if (samAudit.length > 600) samAudit.splice(0, samAudit.length - 600);
    publishSamLab();
  }

  function localName(name) {
    const value = String(name ?? '').trim();
    const index = value.indexOf('\\');
    if (index < 0) return value;
    const authority = lower(value.slice(0, index));
    return authority === '.' || authority === lower(WS.sys.name) ? value.slice(index + 1) : value;
  }

  function lookup(rows, name) {
    const key = lower(localName(name));
    return rows.find(item => lower(item.name) === key || lower(item.sid) === key) || null;
  }

  function show(result) {
    const users = result.users.map(user => Object.freeze({ ...user,
      neverExpires: user.passwordNeverExpires, builtin: /-(500|501)$/.test(user.sid) }));
    const names = new Map(users.map(user => [user.sid, user.name]));
    const groups = result.groups.map(group => {
      const members = [], domainMembers = [];
      for (const sid of group.members) {
        const name = names.get(sid) || logonPrincipals[sid];
        if (name) members.push(name);
        else domainMembers.push(Object.freeze({ sid, name: group.memberNames?.[sid] || sid }));
      }
      return Object.freeze({
        id: group.id, name: group.name, sid: group.sid, description: group.description, builtin: group.builtIn,
        members: Object.freeze(members), domainMembers: Object.freeze(domainMembers),
        memberSids: Object.freeze([...group.members])
      });
    });
    view = { users, groups };
  }

  function request(operation, args = {}, afterApply) {
    const task = pending.then(async () => {
      const targetName = args.username || args.name || args.group || null;
      const beforeUser = targetName ? lookup(view.users, targetName) : null;
      let reply;
      try {
        reply = await WS.runtime.requestEngine({ engine: 'machine', operation: 'machine.sam.' + operation, arguments: args });
      } catch (error) {
        note('sam-' + operation, targetName, false, { code: error.code || null });
        return { ok: false, code: error.code, error: error.message };
      }
      if (!reply.ok) {
        if (reply.error.code === 'InvalidPassword') note('password-policy-reject', beforeUser?.name || targetName, false);
        note('sam-' + operation, targetName, false, { code: reply.error.code });
        return { ok: false, code: reply.error.code, error: reply.error.message };
      }
      const before = view;
      show(reply.result);
      if (operation !== 'list') {
        const afterUser = lookup(view.users, args.name && operation === 'user.rename' ? args.name : targetName || '');
        note('sam-' + operation,
          operation === 'user.rename'
            ? `${beforeUser ? beforeUser.name : targetName} -> ${args.name}`
            : (beforeUser ? beforeUser.name : targetName), true, {
            groupName: args.group || null, memberName: args.member || null,
            targetSid: (afterUser || beforeUser || {}).sid || null,
            targetEnabled: afterUser ? !!afterUser.enabled : null,
            passwordLastSetBefore: beforeUser ? beforeUser.passwordLastSet || null : null,
            passwordLastSetAfter: afterUser ? afterUser.passwordLastSet || null : null
          });
      } else publishSamLab();
      const extra = afterApply?.(before);
      if (operation !== 'list') WS.store.changed('local');
      return { ok: true, ...extra };
    });
    pending = task.then(() => undefined, () => undefined);
    return task;
  }

  async function refresh() {
    const result = await request('list');
    if (!result.ok) throw Object.assign(new Error(result.error), { code: result.code });
  }

  const user = name => lookup(view.users, name);
  const group = name => lookup(view.groups, name);
  const audit = (id, task, text, name) => WS.evt.audit(id, task, text, [
    ['Target Account', [['Account Name', name], ['Account Domain', WS.sys.name]]]
  ]);
  const userAudit = (id, text, name) => audit(id, 'User Account Management', text, name);

  function userProperties({ neverExpires, ...properties }) {
    return { ...properties, ...(neverExpires === undefined ? {} : { passwordNeverExpires: neverExpires }) };
  }

  async function createUser(name, { password, noPassword, ...properties } = {}) {
    return request('user.create', { ...userProperties({ ...properties, neverExpires: properties.neverExpires ?? false }), name, password: noPassword ? undefined : password }, () => {
      const created = user(name);
      userAudit(4720, 'A user account was created.', created.name);
      return { user: created };
    });
  }

  async function setPassword(name, password) {
    return request('user.set-password', { username: localName(name), password }, () => {
      userAudit(4724, "An attempt was made to reset an account's password.", name);
    });
  }

  async function updateUser(name, properties) {
    return request('user.update', { ...userProperties(properties), username: localName(name) }, before => {
      const previous = lookup(before.users, name);
      if (properties.enabled !== undefined && previous?.enabled !== properties.enabled) {
        userAudit(properties.enabled ? 4722 : 4725,
          properties.enabled ? 'A user account was enabled.' : 'A user account was disabled.', name);
      }
    });
  }

  function memberReference(name) {
    const value = localName(name);
    return Object.keys(logonPrincipals).find(sid => lower(logonPrincipals[sid]) === lower(value)) || value;
  }

  function changeMember(add, name, member, displayName) {
    return request(add ? 'group.add-member' : 'group.remove-member',
      { group: localName(name), member: memberReference(member), displayName }, () => {
        WS.evt.audit(add ? 4732 : 4733, 'Security Group Management',
          add ? 'A member was added to a security-enabled local group.' : 'A member was removed from a security-enabled local group.',
          [['Member', [['Account Name', displayName || member]]], ['Group', [['Group Name', name], ['Group Domain', WS.sys.name]]]]);
        if (WS.smbLab) WS.smbLab.record(add ? 'group-member-add' : 'group-member-remove',
          name + ':' + (displayName || member), true, WS.session);
      });
  }

  async function changeNamedMember(add, groupName, name) {
    const value = memberReference(name);
    if (!value.includes('\\')) return changeMember(add, groupName, value);
    if (!WS.sys.view().domain) return { ok: false, code: 'PrincipalNotFound', error: `Principal ${name} was not found.` };
    const directory = WS.directory;
    const { result: domain } = await directory.domain();
    const [authority, identity, extra] = value.split('\\');
    const object = !extra && identity && [domain.netbiosName, domain.dnsName].some(label => lower(label) === lower(authority))
      ? await directory.findIdentity(identity, null, domain.namingContextPartitionId) : null;
    if (!object?.objectSid || !['user', 'group', 'computer'].includes(directory.structuralClass(object))) {
      return { ok: false, code: 'PrincipalNotFound', error: `Principal ${name} was not found in the domain.` };
    }
    const sam = directory.attribute(object, 'sAMAccountName')[0] || object.rdnValue;
    return changeMember(add, groupName, object.objectSid, domain.netbiosName + '\\' + sam);
  }

  WS.sam = {
    refresh, note, available: () => !WS.sys.isDC(),
    users: () => view.users.slice(), groups: () => view.groups.slice(), user, group,
    groupsOf: name => {
      const account = user(name);
      return account ? view.groups.filter(item => item.memberSids.includes(account.sid)).map(item => item.name) : [];
    },
    groupsForToken: sids => {
      const token = new Set(sids.map(lower));
      return view.groups.filter(item => item.memberSids.some(sid => token.has(lower(sid))));
    },
    principalSid: name => user(name)?.sid || group(name)?.sid
      || ({ 'creator owner': 'S-1-3-0', 'creator group': 'S-1-3-1', everyone: 'S-1-1-0',
        system: 'S-1-5-18', 'authenticated users': 'S-1-5-11' })[String(name).trim().toLowerCase()]
      || Object.keys(logonPrincipals).find(sid => sid === memberReference(name)) || null,
    createUser, setPassword, setUser: updateUser,
    changePassword(username, current, password) {
      return request('user.change-password', { username: localName(username), current, password }, () => {
        userAudit(4723, "An attempt was made to change an account's password.", username);
      });
    },
    renameUser: (username, name) => request('user.rename', { username: localName(username), name }),
    deleteUser: username => request('user.delete', { username: localName(username) },
      () => userAudit(4726, 'A user account was deleted.', username)),
    createGroup: (name, description, members = []) => request('group.create',
      { name, description, members: members.map(memberReference) }, () => {
        const created = group(name);
        audit(4731, 'Security Group Management', 'A security-enabled local group was created.', created.name);
        return { group: created };
      }),
    setGroup: (group, { description }) => request('group.update', { group: localName(group), description }),
    renameGroup: (group, name) => request('group.rename', { group: localName(group), name }),
    deleteGroup: group => request('group.delete', { group: localName(group) }),
    addMember: (group, name) => changeNamedMember(true, group, name),
    removeMember: (group, name) => changeNamedMember(false, group, name),
    removeDomainMember: (group, sid) => changeMember(false, group, sid)
  };
})();
