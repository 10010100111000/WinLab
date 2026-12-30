/* Unified Active Directory Domain Facade (WS.domain).
 *
 * Single shared domain query/mutation layer for CMD tools (net, nltest, setspn),
 * PowerShell cmdlets, and GUI consoles. Uses the machine's directory client.
 */
(() => {
  'use strict';
  const WS = window.WS = window.WS || {};

  function attrList(obj, name) {
    if (!obj) return [];
    if (WS.directory?.attribute) {
      const vals = WS.directory.attribute(obj, name);
      if (Array.isArray(vals)) return vals;
      if (vals != null && vals !== '') return [vals];
      return [];
    }
    const raw = obj.attributes && obj.attributes[name];
    if (!raw) return [];
    if (Array.isArray(raw)) return raw.map(v => (v && typeof v === 'object' && 'value' in v ? v.value : v));
    return [raw && typeof raw === 'object' && 'value' in raw ? raw.value : raw];
  }

  function attrOne(obj, name, fallback = '') {
    const vals = attrList(obj, name);
    return vals.length ? vals[0] : fallback;
  }

  function wildcardToRegExp(pattern) {
    const escaped = String(pattern || '*').replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    return new RegExp('^' + escaped + '$', 'i');
  }

  function mapUser(obj) {
    const uac = Number(attrOne(obj, 'userAccountControl', 512)) || 0;
    return {
      id: obj.id,
      sam: String(attrOne(obj, 'sAMAccountName', obj.rdnValue || '')),
      displayName: String(attrOne(obj, 'displayName', attrOne(obj, 'cn', obj.rdnValue || ''))),
      dn: obj.distinguishedName || '',
      sid: obj.objectSid || '',
      description: String(attrOne(obj, 'description', '')),
      upn: String(attrOne(obj, 'userPrincipalName', '')),
      enabled: (uac & 0x2) === 0,
      uac,
      spns: attrList(obj, 'servicePrincipalName').map(String),
      raw: obj
    };
  }

  function mapGroup(obj) {
    const groupType = Number(attrOne(obj, 'groupType', 0)) || 0;
    const builtin = (groupType & 0x1) !== 0 || /cn=builtin,/i.test(obj.distinguishedName || '');
    const scope = (groupType & 0x8) !== 0 ? 'Universal' : (groupType & 0x4) !== 0 ? 'DomainLocal' : 'Global';
    return {
      id: obj.id,
      name: String(attrOne(obj, 'cn', obj.rdnValue || '')),
      sam: String(attrOne(obj, 'sAMAccountName', obj.rdnValue || '')),
      dn: obj.distinguishedName || '',
      sid: obj.objectSid || '',
      description: String(attrOne(obj, 'description', '')),
      scope,
      builtin,
      raw: obj
    };
  }

  async function getDomainInfo() {
    const domain = (await WS.directory.domain()).result;
    let forestName = domain.dnsName;
    const forest = (await WS.directory.forest()).result;
    if (forest?.rootDomainDnsName) forestName = forest.rootDomainDnsName;
    return {
      id: domain.id,
      dnsName: domain.dnsName,
      netbiosName: domain.netbiosName,
      forestName,
      distinguishedName: domain.distinguishedName || '',
      domainSid: domain.domainSid || '',
      partitionId: domain.namingContextPartitionId
    };
  }

  async function listUsers() {
    const domain = await getDomainInfo();
    const query = await WS.directory.searchAll({
      partitionId: domain.partitionId,
      scope: 'subtree',
      filter: { op: 'eq', attribute: 'objectClass', value: { type: 'string', value: 'user' } }
    });
    return query.objects
      .filter(obj => WS.directory.structuralClass(obj) === 'user')
      .map(mapUser)
      .sort((a, b) => a.sam.localeCompare(b.sam));
  }

  async function getUser(identity) {
    const obj = await WS.directory.findIdentity(identity, 'user');
    if (!obj) return null;
    const user = mapUser(obj);
    const { result: { groups: rows } } = await WS.directory.memberOf(obj.id);
    const groups = rows.map(({ group }) => String(attrOne(group, 'sAMAccountName', group.rdnValue)));
    return { ...user, groups };
  }

  async function listGroups(options = {}) {
    {
      const domain = await getDomainInfo();
      const query = await WS.directory.searchAll({
        partitionId: domain.partitionId,
        scope: 'subtree',
        filter: { op: 'eq', attribute: 'objectClass', value: { type: 'string', value: 'group' } }
      });
      let groups = query.objects
        .filter(obj => WS.directory.structuralClass(obj) === 'group')
        .map(mapGroup);
      if (options.builtinOnly) groups = groups.filter(g => g.builtin);
      if (options.excludeBuiltin) groups = groups.filter(g => !g.builtin);
      return groups.sort((a, b) => a.name.localeCompare(b.name));
    }
  }

  async function getGroup(identity) {
    const obj = await WS.directory.findIdentity(identity, 'group');
    if (!obj) return null;
    const group = mapGroup(obj);
    const { result: { members: rows } } = await WS.directory.members(obj.id, false);
    const members = rows.map(({ object }) =>
      String(attrOne(object, 'sAMAccountName', object.rdnValue || object.distinguishedName))
    );
    return { ...group, members };
  }

  function requireDomainName(name) {
    const requested = (name ?? WS.sys.view().domain)?.trim();
    if (!requested) throw Object.assign(new Error('Specify a domain or join this computer to a domain.'), { code: 'DIRECTORY_NOT_FOUND' });
    return requested;
  }

  async function listDomainControllers(name) {
    const requested = requireDomainName(name).replace(/\.$/, '').toLowerCase();
    const { result: domains } = await WS.directory.domains();
    const domain = domains.find(item => item.dnsName.toLowerCase() === requested || item.netbiosName.toLowerCase() === requested);
    if (!domain) throw Object.assign(new Error('Domain not found: ' + requested), { code: 'DIRECTORY_NOT_FOUND' });
    const { result: controllers } = await WS.directory.controllers({ domainId: domain.id });
    return controllers;
  }

  async function locateDomainController(name) {
    const { selected } = await WS.directory.locateController({ domainDnsName: requireDomainName(name) });
    return selected;
  }

  async function listSpns(options = {}) {
    const accountFilter = options.account ? String(options.account).toLowerCase() : null;
    const spnRegex = options.pattern ? wildcardToRegExp(options.pattern) : null;
    const domain = await getDomainInfo();
    const query = await WS.directory.searchAll({
      partitionId: domain.partitionId,
      scope: 'subtree',
      filter: { op: 'present', attribute: 'servicePrincipalName' }
    });
    const results = [];
    for (const obj of query.objects) {
      const sam = String(attrOne(obj, 'sAMAccountName', obj.rdnValue || ''));
      if (accountFilter && sam.toLowerCase() !== accountFilter && sam.toLowerCase() !== accountFilter + '$') {
        continue;
      }
      const spns = attrList(obj, 'servicePrincipalName').map(String).filter(s => !spnRegex || spnRegex.test(s));
      if (spns.length || accountFilter) {
        results.push({
          account: sam,
          dn: obj.distinguishedName || '',
          type: WS.directory.structuralClass(obj),
          spns
        });
      }
    }
    return results;
  }

  async function getPasswordPolicy() {
    const pwd = (await WS.directory.domainPasswordPolicy()) || {};
    const lock = (await WS.directory.accountLockoutPolicy()) || {};
    return {
      minAgeDays: pwd.minPasswordAgeDays ?? 1,
      maxAgeDays: pwd.maxPasswordAgeDays ?? 42,
      minLength: pwd.minPasswordLength ?? 7,
      history: pwd.passwordHistoryCount ?? 24,
      lockoutThreshold: lock.lockoutThreshold ?? 0,
      lockoutMinutes: lock.lockoutDurationMinutes ?? 30,
      lockoutWindowMinutes: lock.lockoutObservationWindowMinutes ?? 30
    };
  }

  async function joinDomain({ domainName, username, password }) {
    const directory = WS.directory;
    const preflight = await directory.joinPreflight({ domainDnsName: domainName });
    const credentials = {
      domainDnsName: domainName,
      expectedDomainGuid: preflight.domainGuid,
      username,
      password
    };
    const prepared = await directory.prepareJoin({
      ...credentials,
      expectedRevision: preflight.directoryRevision
    });
    const enabled = await directory.enableJoinAccount({
      ...credentials,
      expectedRevision: prepared.directoryRevision
    });
    const joined = await directory.joinDomain({
      ...credentials,
      expectedRevision: enabled.directoryRevision
    });
    if (WS.sys?.setDomainMembership) {
      WS.sys.setDomainMembership(domainName, joined);
    }
    return { preflight, prepared, joined };
  }

  async function leaveDomain({ username, password, workgroup = 'WORKGROUP' } = {}) {
    const status = await WS.directory.joinStatus();
    const left = await WS.directory.leaveDomain({
      ...(username ? { username } : {}),
      ...(password ? { password } : {})
    });
    if (WS.sys?.leaveDomainMembership) {
      WS.sys.leaveDomainMembership(workgroup);
    }
    return { status: status?.result, left: left?.result };
  }

  WS.domain = {
    getDomainInfo,
    listUsers,
    getUser,
    listGroups,
    getGroup,
    listDomainControllers, locateDomainController,
    listSpns,
    getPasswordPolicy,
    joinDomain,
    leaveDomain
  };
})();
